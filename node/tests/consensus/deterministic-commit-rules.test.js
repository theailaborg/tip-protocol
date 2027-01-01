/**
 * @file tests/consensus/deterministic-commit-rules.test.js
 * @description Single rules of the deterministic commit, each on a DAG built
 * by hand (no network): which rule decides which wave at the activation, the
 * anchor time lifted rather than skipped, never a commit over a missing
 * certificate (also while an anchor of the old rule is parked), the old rule
 * silent once the new one has applied an anchor, votes counted on the vote
 * round's committee, the committee-change window, and the committee from the
 * round before the activation.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");
const { shake256, canonicalJson, initCrypto, generateMLDSAKeypair, mldsaSign, computeTxId } = require(path.join(SHARED, "crypto"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { nowMs } = require(path.join(SHARED, "time"));
const { initDAG, MemoryStore } = require(path.join(SRC, "dag"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { createShadowDecider } = require(path.join(SRC, "consensus", "shadow-decide"));
const det = require(path.join(SRC, "consensus", "deterministic-commit"));
const participants = require(path.join(SRC, "consensus", "participants"));
const { createMetricsService } = require(path.join(SRC, "services", "metrics-service"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
afterEach(() => { delete process.env[ENV]; jest.useRealTimers(); });

const NODES = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/d"];
const T = CONSENSUS.BFT_TIME_GENESIS_MS + 10_000_000;

function cert(round, author, parents, ts = T + round * 1000, txs = []) {
  const parentHashes = parents.map(p => p.hash);
  return {
    hash: shake256(`cert:${round}:${author}:${parentHashes.join(",")}:${ts}`),
    round, author_node_id: author, parent_hashes: parentHashes, timestamp: ts,
    batch: { hash: shake256(`batch:${round}:${author}`), txs }, acknowledgments: [], signature: "00",
  };
}

/**
 * A full DAG over `rounds` rounds: every certificate names every certificate
 * of the round before. opts.ts(round, author) overrides a timestamp,
 * opts.txs(round, author) gives records, opts.skip(round, author) leaves one out.
 */
function fullDag(rounds, opts = {}) {
  const byRound = [[]];
  for (let r = 1; r <= rounds; r++) {
    const prev = byRound[r - 1];
    byRound.push(NODES.filter(a => !(opts.skip && opts.skip(r, a))).map(a => cert(r, a, opts.parents ? opts.parents(r, a, prev) : prev,
      opts.ts ? opts.ts(r, a) : undefined, opts.txs ? opts.txs(r, a) : [])));
  }
  return byRound;
}

function makeBullshark(dag) {
  const groups = [];
  const b = createBullshark({
    dag, getNodeIds: () => NODES,
    onOrderedTxs: (txs, round, ts, opts = {}) => {
      groups.push({ round, ts, ids: txs.map(t => t.tx_id), voidRotations: opts.voidRotations || [] });
      return { committed: txs.length, dropped: 0 };
    },
  });
  return { b, groups };
}

/** Store certificates round by round and let bullshark see each vote round. */
function feed(dag, b, byRound, upto = byRound.length - 1, from = 1) {
  for (let r = from; r <= upto; r++) {
    for (const c of byRound[r]) dag.saveCertificate(c);
    if (r % 2 === 0) b.onRoundComplete(byRound[r], r);
  }
}

describe("which rule decides which wave", () => {
  test("waves before W* go through the old rule, W* and later through the new one, numbered wave + 1", () => {
    jest.useFakeTimers();
    process.env[ENV] = "9";                          // R* = 9, W* = 4
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    feed(dag, b, fullDag(30));
    const s = b.stats();
    expect(s.deterministic.activation_wave).toBe(4);
    const applied = b.detAppliedAnchors();
    expect(applied[0].wave).toBe(4);                 // W* itself is the rule's
    expect(applied.map(a => a.index)).toEqual(applied.map(a => a.wave + 1));
    // Every wave commits on a full DAG: waves 0 to 3 by the old rule, the rest by the new one.
    expect(s.metrics.anchors_committed - s.metrics.det_anchors_applied).toBe(4);
    expect(applied.map(a => a.wave)).toEqual(Array.from({ length: applied.length }, (_, i) => 4 + i));
  });

  test("with the rule from round 1 its first anchor is wave 0's (no stored cursor is not a cursor at wave 0)", () => {
    jest.useFakeTimers();
    process.env[ENV] = "1";                          // W* = 0
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    feed(dag, b, fullDag(12));
    expect(b.detAppliedAnchors()[0].wave).toBe(0);
  });
});

describe("anchor time", () => {
  test("an anchor whose time is not past the previous anchor's is lifted to just past it, never skipped", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";                          // W* = 2
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    // Wave 4's anchor (round 9, leader NODES[0]) carries a time older than wave 3's anchor.
    const byRound = fullDag(16, { ts: (r, a) => (r === 9 && a === NODES[0] ? T + 1 : T + r * 1000) });
    feed(dag, b, byRound);
    const applied = b.detAppliedAnchors();
    const w3 = applied.find(a => a.wave === 3);
    const w4 = applied.find(a => a.wave === 4);
    expect(w3).toBeTruthy();
    expect(w4).toBeTruthy();
    expect(w4.time).toBe(w3.time + 1);
    expect(b.stats().metrics.bft_time_violations).toBe(0);
  });
});

describe("never a commit over a missing certificate", () => {
  test("a decided anchor whose history misses a certificate waits, also while an old-rule anchor is parked", () => {
    jest.useFakeTimers();
    process.env[ENV] = "7";                          // W* = 3
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    const tx = (r, a) => [{ tx_id: `t${r}${a.slice(-1)}` }];
    const byRound = fullDag(20, { txs: tx });
    // Round 4's certificate by d is not stored yet: wave 1 (old rule, vote round 4) and every
    // later anchor reach it.
    const late = byRound[4].find(c => c.author_node_id === NODES[3]);
    for (let r = 1; r <= 20; r++) {
      for (const c of byRound[r]) if (c !== late) dag.saveCertificate(c);
      if (r % 2 === 0) b.onRoundComplete(byRound[r], r);
    }
    expect(b.stats().metrics.det_anchors_applied).toBe(0);
    // The parked old-rule anchor commits first: the rule decides nothing past it.
    expect(b.stats().deterministic.queued).toBe(0);
    // The gap is visible to the restart back-fill, which pulls it from a peer.
    const gap = b.parkedAnchorGap();
    expect(gap).not.toBeNull();
    expect(gap.round).toBeLessThanOrEqual(4);
    // Parked, the anchor counter does not move, however often rounds complete.
    const parkedIndex = b.stats().consensusIndex;
    b.onRoundComplete(byRound[20], 20);
    expect(b.stats().consensusIndex).toBe(parkedIndex);
    // The certificate arrives: everything commits, nothing twice, the late record once.
    dag.saveCertificate(late);
    b.onCertSaved(late.hash);
    b.onRoundComplete(byRound[20], 20);
    const s = b.stats();
    expect(s.metrics.det_anchors_applied).toBeGreaterThan(5);
    expect(s.deterministic.queued).toBe(0);
    expect(s.consensusIndex).toBeGreaterThan(parkedIndex);
  });

  test("an old-rule anchor parked across the activation commits on its own, as on a node that had the certificate", () => {
    jest.useFakeTimers();
    process.env[ENV] = "7";                          // W* = 3
    const tx = (r, a) => [{ tx_id: `t${r}${a.slice(-1)}` }];
    const byRound = fullDag(20, { txs: tx });
    // On A, round 4's certificate by d lands only after round 8 completed; B has it on time.
    const late = byRound[4].find(c => c.author_node_id === NODES[3]);
    const dagA = initDAG({ dbPath: ":memory:" });
    const A = makeBullshark(dagA);
    for (let r = 1; r <= 8; r++) {
      for (const c of byRound[r]) if (c !== late) dagA.saveCertificate(c);
      if (r % 2 === 0) A.b.onRoundComplete(byRound[r], r);
    }
    dagA.saveCertificate(late);
    A.b.onCertSaved(late.hash);
    feed(dagA, A.b, byRound, 20, 9);
    const dagB = initDAG({ dbPath: ":memory:" });
    const B = makeBullshark(dagB);
    feed(dagB, B.b, byRound, 20);
    const shape = (groups) => groups.map(g => ({ round: g.round, ids: g.ids }));
    expect(shape(A.groups)).toEqual(shape(B.groups));
    expect(A.b.stats().metrics.det_anchors_applied).toBe(B.b.stats().metrics.det_anchors_applied);
  });

  test("once the rule has applied an anchor, the old rule never commits again (a parked old anchor stays silent)", () => {
    jest.useFakeTimers();
    process.env[ENV] = "7";                          // W* = 3
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    const byRound = fullDag(20);
    feed(dag, b, byRound);
    const s1 = b.stats();
    expect(s1.metrics.det_anchors_applied).toBeGreaterThan(3);
    const before = s1.metrics.anchors_committed;
    const lc = b.lastCommittedRound();
    // A late re-check of an old vote round (the late-cert re-trigger) does nothing.
    b.onRoundComplete(byRound[4], 4);
    b.driveCommit(6);
    expect(b.stats().metrics.anchors_committed).toBe(before);
    expect(b.lastCommittedRound()).toBe(lc);
  });

  test("a late old-rule retry cannot rewind a frontier advanced across activation", () => {
    jest.useFakeTimers();
    process.env[ENV] = "7";
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    const rows = fullDag(8);
    const late = rows[4].pop();  // The round 5 leader still names this parent.
    feed(dag, b, rows);
    expect(b.parkedAnchorGap()?.round).toBe(4);

    b.markOrderedUpTo(8);
    const before = b.stats().metrics.anchors_committed;
    dag.saveCertificate(late);
    b.onCertSaved(late.hash);
    expect(b.parkedAnchorGap()).toBeNull();
    expect(b.lastCommittedRound()).toBe(8);
    expect(b.stats().metrics.anchors_committed).toBe(before);
  });

  test("a parked deterministic anchor exposes its missing grandparent for backfill", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    const rows = fullDag(6);
    const late = rows[3].pop();  // All four direct parents at round 4 are present.
    feed(dag, b, rows);
    expect(b.stats().deterministic.queued).toBe(1);
    expect(b.parkedAnchorGap()?.round).toBe(3);
    const parkedIndex = b.stats().consensusIndex;
    feed(dag, b, rows);
    expect(b.stats().consensusIndex).toBe(parkedIndex);

    dag.saveCertificate(late);
    expect(b.recheckParkedAnchor()).toBe(true);
    expect(b.parkedAnchorGap()).toBeNull();
    expect(b.lastCommittedRound()).toBe(6);
    expect(b.stats().consensusIndex).toBeGreaterThan(parkedIndex);
  });
});

describe("a decision that waits for a certificate at or below the last committed round", () => {
  // Round 6's certificate by d never came, and the anchor of round 5 committed without it. Every later
  // certificate names it, and the catch-up asks from round 7: only the gap brings it.
  // fewVotes: only d itself names d's certificate of round 7, the next anchor.
  function stuck(rounds, fewVotes = false) {
    jest.useFakeTimers();
    process.env[ENV] = "1";
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    const rows = fullDag(20, fewVotes ? { parents: (r, a, prev) => (r === 8 && a !== NODES[3] ? prev.filter((p) => p.author_node_id !== NODES[3]) : prev) } : {});
    const late = rows[6].splice(fewVotes ? 2 : 3, 1)[0];
    feed(dag, b, rows, rounds);
    return { dag, b, rows, late };
  }

  /** What an operator sees for it on /metrics. */
  function waitingMetric(b) {
    const consensus = { current: { stats: () => ({ bullshark: b.stats() }) } };
    const body = createMetricsService({ dag: new MemoryStore(), config: { nodeId: "n1" }, consensus, network: null }).buildBody();
    return /^tip_bullshark_commit_waiting_seconds(?:\{[^}]*\})? (\S+)$/m.exec(body)?.[1];
  }

  test.each([-3600000, 3600000])("the age is the time waited, also when the wall clock is set by %i ms", (step) => {
    const { b } = stuck(12);
    jest.advanceTimersByTime(2000);
    jest.setSystemTime(nowMs() + step);
    jest.advanceTimersByTime(2000);
    expect(b.parkedAnchorGap()).toEqual({ round: 6, ageMs: 4000 });
    expect(waitingMetric(b)).toBe("4");
  });

  test("reports the gap with its age, and commits on once the certificate is stored", () => {
    const { dag, b, rows, late } = stuck(12);
    expect(b.lastCommittedRound()).toBe(6);
    expect(b.stats().deterministic.queued).toBe(0);
    jest.advanceTimersByTime(4000);
    feed(dag, b, rows, 14, 13);                      // still waiting for the same one: the age goes on
    expect(b.lastCommittedRound()).toBe(6);
    expect(b.parkedAnchorGap()).toEqual({ round: 6, ageMs: 4000 });
    expect(waitingMetric(b)).toBe("4");
    dag.saveCertificate(late);
    expect(b.parkedAnchorGap()).toBeNull();
    expect(waitingMetric(b)).toBe("0");
    feed(dag, b, rows, 16, 15);
    expect(b.lastCommittedRound()).toBe(16);
    expect(b.parkedAnchorGap()).toBeNull();
  });

  test("the back-fill fetches it, and a decision that waits for nothing reports no gap", async () => {
    const { dag, b, rows, late } = stuck(12);
    jest.advanceTimersByTime(4000);
    const { createBackfill } = require(path.join(SRC, "consensus", "backfill"));
    const asked = [];
    const bf = createBackfill({
      narwhal: {}, bullshark: b, log: { info() { }, warn() { } }, peers: () => ["peer"], afterMs: 3000,
      syncFromPeer: async (_p, { fromRound }) => { asked.push(fromRound); if (fromRound <= late.round) dag.saveCertificate(late); return { imported: 1 }; },
    });
    await bf.tick();
    expect(asked).toEqual([5]);
    feed(dag, b, rows, 20, 13);
    expect(b.lastCommittedRound()).toBe(20);
    jest.advanceTimersByTime(4000);
    expect(await bf.tick()).toBeNull();
  });

  test("the node's own catch-up, which steps through the rounds again, does not start the age over", () => {
    const { dag, b, late } = stuck(12, true);
    expect(b.lastCommittedRound()).toBe(6);
    for (let k = 0; k < 4; k++) { jest.advanceTimersByTime(1000); b.driveCommit(12); }
    expect(b.parkedAnchorGap()).toEqual({ round: 6, ageMs: 4000 });
    dag.saveCertificate(late);
    b.driveCommit(12);
    expect(b.parkedAnchorGap()).toBeNull();
    expect(b.lastCommittedRound()).toBe(12);
  });

  test("a snapshot install forgets the gap", () => {
    const { b } = stuck(12);
    expect(b.parkedAnchorGap()).not.toBeNull();
    b.alignToSnapshot(12, 6);
    expect(b.parkedAnchorGap()).toBeNull();
  });
});

describe("an anchor needs a parent quorum", () => {
  test("an anchor naming fewer than Q previous-round committee parents is skipped, not committed", () => {
    jest.useFakeTimers();
    process.env[ENV] = "3";                          // W* = 1
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    const byRound = [[]];
    for (let r = 1; r <= 14; r++) {
      const prev = byRound[r - 1];
      byRound.push(NODES.map(a => {
        // Wave 3's anchor (round 7, leader NODES[3]) names a single parent (it could only
        // enter a DAG through a pull that could not check it).
        if (r === 7 && a === NODES[3]) return cert(r, a, prev.slice(0, 1));
        return cert(r, a, prev);
      }));
    }
    feed(dag, b, byRound);
    const waves = b.detAppliedAnchors().map(x => x.wave);
    expect(waves).toContain(2);
    expect(waves).toContain(4);
    expect(waves).not.toContain(3);
  });
});

describe("restart before the rule's first anchor", () => {
  test("a straggler below the last old-rule anchor stays unordered and commits as on a node without the restart", () => {
    jest.useFakeTimers();
    process.env[ENV] = "15";                         // the old rule throughout
    // d's round-3 certificate is a straggler: no round-4 certificate but d's own names it, and
    // d's round-4 certificate reaches the others only at round 5. Wave 1 (anchor b at 3) commits
    // without it; wave 2 (anchor c at 5) commits it.
    const r1 = NODES.map(a => cert(1, a, []));
    const r2 = NODES.map(a => cert(2, a, r1));
    const r3 = NODES.map(a => cert(3, a, r2, undefined, [{ tx_id: `t3${a.slice(-1)}` }]));
    const S = r3[3];
    const r4 = NODES.map(a => cert(4, a, a === NODES[3] ? r3 : r3.slice(0, 3)));
    const r5 = NODES.map(a => cert(5, a, r4, undefined, [{ tx_id: `t5${a.slice(-1)}` }]));
    const r6 = NODES.map(a => cert(6, a, r5));
    const order = [r1, r2, r3, r4.slice(0, 3), r5, r6];
    const run = (restart) => {
      const dag = initDAG({ dbPath: ":memory:" });
      const applied = [];
      const mk = () => createBullshark({ dag, getNodeIds: () => NODES, onOrderedTxs: (txs) => { applied.push(...txs.map(t => t.tx_id)); return { committed: txs.length, dropped: 0 }; } });
      let b = mk();
      for (const [i, row] of order.entries()) {
        if (i === 4) {
          dag.saveCertificate(r4[3]);                 // d's late round-4 certificate
          if (restart) b = mk();                     // restart after wave 1, before wave 2
        }
        for (const c of row) dag.saveCertificate(c);
        if (row[0].round % 2 === 0) b.onRoundComplete(row, row[0].round);
      }
      return applied;
    };
    const straight = run(false);
    const restarted = run(true);
    expect(straight).toContain(S.batch.txs[0].tx_id);
    expect(restarted).toEqual(straight);
  });
});

describe("votes on the vote round's committee", () => {
  const C0 = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/d", "tip://node/e", "tip://node/f"];
  const C1 = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/d", "tip://node/e", "tip://node/g"];

  function decider(votesAtVoteRound) {
    // Round 1 propose (wave 0), round 2 vote. The committee changes at round 2 (a vote round,
    // as rotations take effect). Voters for the anchor: f (left), a and b.
    const certs = new Map();
    const put = (c) => { certs.set(c.hash, c); return c; };
    const anchor = put(cert(1, "tip://node/a", []));
    const others = ["b", "c", "d", "e", "f"].map(x => put(cert(1, `tip://node/${x}`, [])));
    const r1 = [anchor, ...others];
    const votes = [
      put(cert(2, "tip://node/f", r1)),
      put(cert(2, "tip://node/a", r1)),
      put(cert(2, "tip://node/b", r1)),
      put(cert(2, "tip://node/c", others)), put(cert(2, "tip://node/d", others)),
      put(cert(2, "tip://node/e", others)), put(cert(2, "tip://node/g", others)),
    ];
    return createShadowDecider({
      getCertificate: (h) => certs.get(h) || null,
      getCertificateByAuthorRound: (a, r) => [...certs.values()].find(c => c.author_node_id === a && c.round === r) || null,
      getCertificatesByRound: (r) => [...certs.values()].filter(c => c.round === r),
      committeeAt: (r) => (r >= 2 ? C1 : C0),
      floorWave: 0, lastCommittedWave: -1, votesAtVoteRound, maxWalkWaves: Infinity,
    }).advance(2);
  }

  test("a vote from a member who left at the vote round does not count (2 of the new committee < V = 3)", () => {
    expect(decider(true)).toEqual([]);
  });

  test("the read-only shadow (propose-round committee, as on mainnet) counts it", () => {
    expect(decider(false).map(a => a.wave)).toEqual([0]);
  });
});

describe("votes on the vote round's committee, in bullshark", () => {
  test("at a rotation wave a vote from a member who left does not make a direct commit", () => {
    jest.useFakeTimers();
    process.env[ENV] = "3";                          // W* = 1
    const C0 = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/d"];
    const C1 = ["tip://node/a", "tip://node/b", "tip://node/c", "tip://node/e"];
    const committeeAt = (r) => (r >= 6 ? C1 : C0);   // a rotation takes effect at vote round 6
    const dag = initDAG({ dbPath: ":memory:" });
    const b = createBullshark({ dag, getNodeIds: (r) => committeeAt(r == null ? 99 : r), onOrderedTxs: () => ({ committed: 0, dropped: 0 }) });
    const byRound = [[]];
    for (let r = 1; r <= 12; r++) {
      const prev = byRound[r - 1];
      const authors = committeeAt(r);
      byRound.push(authors.map(a => {
        let parents = prev.filter(p => committeeAt(r - 1).includes(p.author_node_id));
        // Wave 2 (anchor by c at round 5): at vote round 6 only a votes among the new committee.
        if (r === 6 && a !== "tip://node/a") parents = parents.filter(p => p.author_node_id !== "tip://node/c");
        return cert(r, a, parents);
      }));
      // d (left at round 6) still makes a round-6 certificate that votes for the anchor.
      if (r === 6) byRound[6].push(cert(6, "tip://node/d", byRound[5]));
    }
    feed(dag, b, byRound);
    const w2 = b.detAppliedAnchors().find(a => a.wave === 2);
    expect(w2).toBeTruthy();
    expect(w2.direct).toBe(false);               // committed through wave 3's path, not by d's vote
  });
});

describe("committee-change window", () => {
  test("a wave is decidable only while its vote round is within LEAD rounds of the last applied anchor", () => {
    process.env[ENV] = "21";
    const LEAD = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
    // From the round before the activation while nothing is applied under the rule.
    const top = (last) => { let w = 0; while (det.canDecideWave(w + 1, last)) w++; return w; };
    expect(2 * top(0) + 2).toBe(20 + LEAD - ((20 + LEAD) % 2));
    expect(det.canDecideWave((40 + LEAD - 2) / 2, 40)).toBe(true);
    expect(det.canDecideWave((40 + LEAD) / 2, 40)).toBe(false);
    // An odd committed round (markOrderedUpTo can set one): the vote round, not the propose
    // round, must fit. A rotation committed at 42 takes effect at 42 + LEAD at the earliest.
    expect(det.canDecideWave((40 + LEAD) / 2, 41)).toBe(false);
    expect(det.canDecideWave((40 + LEAD) / 2 - 1, 41)).toBe(true);
  });
});

// A rotation record over NODES' committee (stored as rotation 1 by withCommittee), signed by `signers`
// with `keys` (default their own); opts override any field after signing.
const KEYS = {};
beforeAll(async () => { await initCrypto(); for (const id of NODES) KEYS[id] = generateMLDSAKeypair(); });
function withCommittee(dag) {
  dag.saveCommitteeRotation({
    rotation_number: 1, effective_round: 2, committee: NODES.map(id => ({ node_id: id, public_key: KEYS[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "rules-test", committed_at: T,
  });
  return dag;
}
/** The record as it travels: under the id of its content. */
function rotation(data) {
  const tx = { tx_type: "COMMITTEE_ROTATION", timestamp: 1_767_225_600_000, prev: [], data };
  return { ...tx, tx_id: computeTxId(tx) };
}
function rotationRecord(effective_round, { rotation_number = 2, signers = NODES.slice(0, 3), keys = KEYS, ...over } = {}) {
  const new_committee = NODES.map(id => ({ node_id: id, public_key: KEYS[id].publicKey }));
  const payload_hash = shake256(canonicalJson({ rotation_number, effective_round, committee: new_committee }));
  const cosignatures = signers.map(id => ({ signer_kind: "node", signer_ref: id, signature: mldsaSign(`rotation:${payload_hash}:${id}`, keys[id].privateKey) }));
  return { rotation_number, effective_round, new_committee, payload_hash, cosignatures, ...over };
}

describe("past the committee-change window", () => {
  // Waves 0 to 5: the vote-round certificates of waves 0 to 3 leave the anchor out (no votes);
  // waves 4 and 5 vote normally. The window allows deciding waves 0 to 2 only.
  function build(rotationAt = null, effective = 60, data = null) {
    const certs = new Map();
    const byRound = [[]];
    for (let r = 1; r <= 12; r++) {
      const w = Math.floor((r - 1) / 2);
      const suppressed = r % 2 === 0 && w <= 3;
      const leaderPrev = NODES[Math.floor((r - 2) / 2) % 4];
      const prev = byRound[r - 1];
      const row = NODES.map(a => {
        const parents = suppressed && a !== leaderPrev ? prev.filter(c => c.author_node_id !== leaderPrev) : prev;
        const txs = rotationAt === r && a === NODES[1] ? [rotation(data || { effective_round: effective })] : [];
        const c = cert(r, a, parents, undefined, txs);
        certs.set(c.hash, c);
        return c;
      });
      byRound.push(row);
    }
    return certs;
  }
  function decide(certs, extendWindow) {
    return createShadowDecider({
      getCertificate: (h) => certs.get(h) || null,
      getCertificateByAuthorRound: (a, r) => [...certs.values()].find(c => c.author_node_id === a && c.round === r) || null,
      getCertificatesByRound: (r) => [...certs.values()].filter(c => c.round === r),
      committeeAt: () => NODES, floorWave: 0, lastCommittedWave: -1, requireParentQuorum: true,
      votesAtVoteRound: true, maxWalkWaves: Infinity, canDecide: (w) => w <= 2, extendWindow,
    });
  }

  test("nothing decidable inside the window: without the extension the rule waits for ever", () => {
    const d = decide(build(), null);
    expect(d.advance(12)).toEqual([]);
    expect(d.advance(12)).toEqual([]);
  });

  test("a rejected newer chain leaves the older eligible anchor decidable", () => {
    const checked = [];
    const d = decide(build(), (_hash, wave) => {
      checked.push(wave);
      return wave === 4;
    });

    // Both waves have votes. One advance must find wave 4 even if wave 5 is ineligible.
    const direct = d.advance(12).find(row => row.direct);
    expect(direct?.wave).toBe(4);
    expect(d.decisionAt(4)).toMatchObject({ direct: true, anchor: direct.anchor });
    expect(d.decisionAt(5)).toBeUndefined();
    expect(checked).toEqual([5, 4]);
  });

  test("with a rotation-free chain it decides past the window", () => {
    const d = decide(build(), () => true);
    const out = d.advance(12);
    expect(out.length).toBeGreaterThan(0);
    expect(out[out.length - 1].wave).toBe(5);
    expect(d.stats().shadow_window_extensions).toBe(1);
  });

  test("bullshark: no vote for longer than the window, then votes again: the rule resumes", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";                          // W* = 2
    const LEAD = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
    const lastSuppressed = 2 + LEAD / 2 + 3;         // past the window
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    const byRound = [[]];
    const rounds = 2 * lastSuppressed + 12;
    for (let r = 1; r <= rounds; r++) {
      const w = Math.floor((r - 1) / 2);
      const leaderPrev = NODES[Math.floor((r - 2) / 2) % 4];
      const suppressed = r % 2 === 0 && w >= 2 && w <= lastSuppressed;
      const prev = byRound[r - 1];
      byRound.push(NODES.map(a => cert(r, a, suppressed && a !== leaderPrev ? prev.filter(c => c.author_node_id !== leaderPrev) : prev)));
    }
    feed(dag, b, byRound);
    const s1 = b.stats();
    expect(s1.deterministic.decider.shadow_window_extensions).toBeGreaterThan(0);
    expect(s1.deterministic.last_applied_wave).toBeGreaterThan(lastSuppressed);
  });

  test("bullshark's gate: a signed COMMITTEE_ROTATION record in the chain keeps it waiting", () => {
    jest.useFakeTimers();
    process.env[ENV] = "1";
    const dag = withCommittee(initDAG({ dbPath: ":memory:" }));
    const { b } = makeBullshark(dag);                // before the certificates: none of them ordered
    const certs = build(7, 60, rotationRecord(60));
    for (const c of certs.values()) dag.saveCertificate(c);
    const withRotation = b._chainIsRotationFree([...certs.values()].find(c => c.round === 11 && c.author_node_id === NODES[1]).hash);
    expect(withRotation).toBe(false);
    const dag2 = initDAG({ dbPath: ":memory:" });
    const b2 = makeBullshark(dag2).b;
    const certs2 = build(null);
    for (const c of certs2.values()) dag2.saveCertificate(c);
    expect(b2._chainIsRotationFree([...certs2.values()].find(c => c.round === 11 && c.author_node_id === NODES[1]).hash)).toBe(true);
    // A rotation the lead rule refuses (sooner than LEAD rounds after any round the chain can
    // commit it), or one taking effect after every round the decision reads, changes nothing.
    const LEAD = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
    for (const [eff, w, expected] of [[LEAD - 5, 5, true], [LEAD + 40, 5, true], [LEAD + 5, 40, false]]) {
      const dag3 = withCommittee(initDAG({ dbPath: ":memory:" }));
      const b3 = makeBullshark(dag3).b;
      const certs3 = build(7, eff, rotationRecord(eff));
      for (const c of certs3.values()) dag3.saveCertificate(c);
      const top = [...certs3.values()].find(c => c.round === 11 && c.author_node_id === NODES[1]).hash;
      expect({ eff, w, free: b3._chainIsRotationFree(top, w) }).toEqual({ eff, w, free: expected });
    }
  });
});

describe("bullshark's gate ignores a rotation record that can never take effect", () => {
  const free = (data) => {
    process.env[ENV] = "1";
    const dag = withCommittee(initDAG({ dbPath: ":memory:" }));
    const { b } = makeBullshark(dag);
    const certs = [];
    // Same chain as the window tests: rounds 1 to 11, the record in NODES[1]'s round-7 certificate.
    const byRound = fullDag(11, { txs: (r, a) => (r === 7 && a === NODES[1] ? [rotation(data)] : []) });
    for (const row of byRound) for (const c of row) { dag.saveCertificate(c); certs.push(c); }
    return b._chainIsRotationFree(certs.find(c => c.round === 11 && c.author_node_id === NODES[1]).hash, 40);
  };
  const EFF = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS + 5;

  test("control: the next rotation, signed by a quorum of the previous committee, holds it", () => {
    expect(free(rotationRecord(EFF))).toBe(false);
  });

  test("a copy under its id, seen before it, does not hide it", () => {
    const real = rotation(rotationRecord(EFF));
    const copy = { ...real, data: { ...real.data, cosignatures: [] } };
    const walk = (rows) => {
      process.env[ENV] = "1";
      const dag = withCommittee(initDAG({ dbPath: ":memory:" }));
      const { b } = makeBullshark(dag);
      const byRound = fullDag(11, { txs: rows });
      for (const row of byRound) for (const c of row) dag.saveCertificate(c);
      const top = (round) => byRound.flat().find(c => c.round === round && c.author_node_id === NODES[1]).hash;
      return [b._chainIsRotationFree(top(5), 40), b._chainIsRotationFree(top(11), 40)];
    };
    expect(walk((r, a) => (r === 3 && a === NODES[2] ? [copy] : r === 7 && a === NODES[1] ? [real] : []))).toEqual([true, false]);
    expect(walk((r, a) => (r === 3 && a === NODES[2] ? [copy] : []))).toEqual([true, true]);
  });

  test("signatures by other keys, too few signers, or a payload that is not the signed one do not", () => {
    const strangers = Object.fromEntries(NODES.map(id => [id, generateMLDSAKeypair()]));
    expect(free(rotationRecord(EFF, { keys: strangers }))).toBe(true);
    expect(free(rotationRecord(EFF, { signers: NODES.slice(0, 2) }))).toBe(true);
    expect(free(rotationRecord(EFF, { effective_round: EFF + 1 }))).toBe(true);
    expect(free({ effective_round: EFF })).toBe(true);
  });

  test("a record that is not the next rotation does not", () => {
    expect(free(rotationRecord(EFF, { rotation_number: 3 }))).toBe(true);
    expect(free(rotationRecord(EFF, { rotation_number: 1 }))).toBe(true);
  });

  test("leaders' votes withheld past the window and a forged rotation planted: the rule resumes", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";                          // W* = 2
    const LEAD = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
    const lastSuppressed = 2 + LEAD / 2 + 3;
    const dag = withCommittee(initDAG({ dbPath: ":memory:" }));
    const { b } = makeBullshark(dag);
    const forged = rotationRecord(LEAD + 10, { keys: Object.fromEntries(NODES.map(id => [id, generateMLDSAKeypair()])) });
    const byRound = [[]];
    for (let r = 1; r <= 2 * lastSuppressed + 12; r++) {
      const w = Math.floor((r - 1) / 2);
      const leaderPrev = NODES[Math.floor((r - 2) / 2) % 4];
      const suppressed = r % 2 === 0 && w >= 2 && w <= lastSuppressed;
      const prev = byRound[r - 1];
      // Planted in the history the first anchor past the window would commit.
      const txs = (a) => (r === 2 * lastSuppressed && a === NODES[2] ? [rotation(forged)] : []);
      byRound.push(NODES.map(a => cert(r, a, suppressed && a !== leaderPrev ? prev.filter(c => c.author_node_id !== leaderPrev) : prev, undefined, txs(a))));
    }
    feed(dag, b, byRound);
    expect(b.stats().deterministic.last_applied_wave).toBeGreaterThan(lastSuppressed);
  });
});

describe("past the committee-change window, after a restart", () => {
  test("a node that restarts once a long leader stall is over decides the same waves as one that saw every round", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";                                   // W* = 2
    const LEAD = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
    const lastStalled = 2 + LEAD / 2 + 3;                     // leaders' votes withheld until past the window
    const eff = 70;                                           // a committee change taking effect later
    const rounds = 120;
    const byRound = [[]];
    for (let r = 1; r <= rounds; r++) {
      const w = Math.floor((r - 1) / 2);
      const leaderPrev = NODES[Math.floor((r - 2) / 2) % NODES.length];
      const stalled = r % 2 === 0 && w >= 2 && w <= lastStalled;
      const prev = byRound[r - 1];
      byRound.push(NODES.map(a => cert(r, a, stalled && a !== leaderPrev ? prev.filter(c => c.author_node_id !== leaderPrev) : prev,
        undefined, r === 7 && a === NODES[1] ? [rotation({ effective_round: eff })] : [])));
    }
    const dagB = initDAG({ dbPath: ":memory:" });
    const B = makeBullshark(dagB);
    feed(dagB, B.b, byRound, rounds);
    // A has the same certificates but restarts after the stall, then sees only new rounds.
    const dagA = initDAG({ dbPath: ":memory:" });
    let A = makeBullshark(dagA);
    feed(dagA, A.b, byRound, 62);
    for (let r = 63; r <= 70; r++) for (const c of byRound[r]) dagA.saveCertificate(c);
    A = makeBullshark(dagA);
    feed(dagA, A.b, byRound, rounds, 71);
    expect(B.b.stats().deterministic.last_applied_wave).toBeGreaterThan(lastStalled);
    expect(A.b.stats().deterministic.last_applied_wave).toBe(B.b.stats().deterministic.last_applied_wave);
  });
});

describe("a committee change no wave before its effective round can commit", () => {
  // R* = 5. A signed next rotation rides NODES[1]'s round-7 certificate (the anchor at round 9 orders it,
  // well before EFF - LEAD). From wave 2 until past EFF only the leader names its own anchor (1 vote,
  // V = 2), then votes come back. EFF is clear of the rotation hold around R*.
  const LEAD = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
  const EFF = 5 + 2 * LEAD + 5;
  const LAST_STALLED = Math.floor(EFF / 2) + 3;
  const ROUNDS = 2 * LAST_STALLED + 16;
  let change = null;
  const theChange = () => (change = change || rotation(rotationRecord(EFF)));

  /** hold: { wave, author, votes }: that member's vote-round certificate (naming the anchor or not) is late: no later certificate names it. */
  function build(hold = null, ride = (r, a) => (r === 7 && a === NODES[1] ? [theChange()] : [])) {
    const byRound = [[]];
    let held = null;
    for (let r = 1; r <= ROUNDS; r++) {
      const w = Math.floor((r - 1) / 2);
      const leaderPrev = NODES[Math.floor((r - 2) / 2) % NODES.length];
      const stalled = r % 2 === 0 && w >= 2 && w <= LAST_STALLED;
      const prev = byRound[r - 1].filter(c => c !== held);
      const row = NODES.map(a => {
        const isHeld = hold && r === 2 * hold.wave + 2 && a === hold.author;
        const parents = (stalled && a !== leaderPrev && !(isHeld && hold.votes)) ? prev.filter(c => c.author_node_id !== leaderPrev) : prev;
        return cert(r, a, parents, undefined, ride(r, a));
      });
      if (hold && r === 2 * hold.wave + 2) held = row.find(c => c.author_node_id === hold.author);
      byRound.push(row);
    }
    return { byRound, held };
  }
  function run(byRound, skip = null) {
    const dag = withCommittee(initDAG({ dbPath: ":memory:" }));
    const node = makeBullshark(dag);
    for (let r = 1; r < byRound.length; r++) {
      for (const c of byRound[r]) if (c !== skip) dag.saveCertificate(c);
      if (r % 2 === 0) node.b.onRoundComplete(byRound[r], r);
    }
    return { dag, ...node };
  }
  const anchors = (b) => b.detAppliedAnchors().map(a => `${a.wave}|${a.anchor}|${a.index}|${a.time}`);
  const voidedWith = (groups) => groups.filter(g => g.ids.includes(theChange().tx_id)).map(g => g.voidRotations);

  test("the change is refused and the rule decides past it on the committee in force (it waited for ever before)", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    const { b, groups } = run(build().byRound);
    const s = b.stats();
    expect(s.deterministic.last_applied_wave).toBeGreaterThan(LAST_STALLED);
    expect(s.metrics.det_rotations_voided).toBe(1);
    expect(voidedWith(groups)).toEqual([[theChange().tx_id]]);
  });

  test("a certificate that could still vote keeps it waiting; when it votes, the change commits as on a node that had it", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    const { byRound, held } = build({ wave: 20, author: NODES[2], votes: true });
    const A = run(byRound, held);
    expect(A.b.stats().deterministic.last_applied_wave).toBeLessThan(20);
    expect(A.b.stats().metrics.det_rotations_voided).toBe(0);
    A.dag.saveCertificate(held);
    for (let i = 0; i < 3; i++) A.b.onRoundComplete(byRound[ROUNDS], ROUNDS);
    const B = run(byRound);
    expect(A.b.stats().deterministic.last_applied_wave).toBeGreaterThan(LAST_STALLED);
    expect(anchors(A.b)).toEqual(anchors(B.b));
    expect(voidedWith(A.groups)).toEqual([[]]);
    expect(voidedWith(B.groups)).toEqual([[]]);
  });

  test("a copy under its id in an earlier certificate does not keep it waiting", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    // The late certificate votes for wave 7, before the change rides (round 21): only the copy is below that anchor.
    const copy = { ...theChange(), data: { ...theChange().data, cosignatures: [] } };
    const applied = (withCopy) => {
      const { byRound, held } = build({ wave: 7, author: NODES[2], votes: true }, (r, a) => (a !== NODES[1] ? [] : r === 21 ? [theChange()] : r === 7 && withCopy ? [copy] : []));
      const { b } = run(byRound, held);
      return [b.stats().deterministic.last_applied_wave, b.stats().metrics.det_rotations_voided];
    };
    expect(applied(false)[0]).toBeGreaterThan(LAST_STALLED);
    expect(applied(true)).toEqual(applied(false));
  });

  test("when the late certificate does not vote, both nodes refuse the change and apply the same anchors", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    const { byRound, held } = build({ wave: 20, author: NODES[2], votes: false });
    const A = run(byRound, held);
    expect(A.b.stats().metrics.det_rotations_voided).toBe(0);
    A.dag.saveCertificate(held);
    for (let i = 0; i < 3; i++) A.b.onRoundComplete(byRound[ROUNDS], ROUNDS);
    const B = run(byRound);
    expect(A.b.stats().deterministic.last_applied_wave).toBeGreaterThan(LAST_STALLED);
    expect(anchors(A.b)).toEqual(anchors(B.b));
    expect(voidedWith(A.groups)).toEqual([[theChange().tx_id]]);
    expect(voidedWith(B.groups)).toEqual([[theChange().tx_id]]);
  });

  test("a node that restarts during the stall decides the same anchors and refuses the same change", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    const { byRound } = build();
    const B = run(byRound);
    const dag = withCommittee(initDAG({ dbPath: ":memory:" }));
    let A = makeBullshark(dag);
    feed(dag, A.b, byRound, 60);
    const before = A.groups;
    A = makeBullshark(dag);
    feed(dag, A.b, byRound, ROUNDS, 61);
    expect(anchors(A.b)).toEqual(anchors(B.b).slice(-anchors(A.b).length));
    expect(A.b.stats().deterministic.last_applied_wave).toBe(B.b.stats().deterministic.last_applied_wave);
    expect(voidedWith([...before, ...A.groups])).toEqual([[theChange().tx_id]]);
  });

  test("a late certificate at a wave whose anchor cannot order the change does not hold it: both nodes refuse it alike", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    // Wave 3's anchor (round 7) is not above the record's certificate: committing it never orders the record.
    for (const votes of [false, true]) {
      const { byRound, held } = build({ wave: 3, author: NODES[2], votes });
      const A = run(byRound, held);
      const B = run(byRound);
      expect({ votes, wave: A.b.stats().deterministic.last_applied_wave > LAST_STALLED }).toEqual({ votes, wave: true });
      expect(anchors(A.b)).toEqual(anchors(B.b));
      expect(voidedWith(A.groups)).toEqual([[theChange().tx_id]]);
      expect(voidedWith(B.groups)).toEqual([[theChange().tx_id]]);
    }
  });

  test("only anchors that could order the record count, and a member with no certificate there is a possible vote", () => {
    process.env[ENV] = "5";
    const { byRound, held } = build({ wave: 20, author: NODES[2], votes: false });
    const certs = new Map();
    for (const row of byRound) for (const c of row) if (c !== held) certs.set(c.hash, c);
    const d = createShadowDecider({
      getCertificate: (h) => certs.get(h) || null,
      getCertificateByAuthorRound: (a, r) => [...certs.values()].find(c => c.author_node_id === a && c.round === r) || null,
      getCertificatesByRound: (r) => [...certs.values()].filter(c => c.round === r),
      committeeAt: () => NODES, floorWave: 2, lastCommittedWave: 1, requireParentQuorum: true, votesAtVoteRound: true,
    });
    const w20 = byRound[41].find(c => c.author_node_id === NODES[0]).hash;
    expect(d.noDirectCommitBefore(EFF, () => false)).toBe(true);
    expect(d.noDirectCommitBefore(42, () => true)).toBe(true);           // waves 2 to 19: one vote each, V = 2
    expect(d.noDirectCommitBefore(EFF, () => true)).toBe(false);         // wave 20: its leader's vote and NODES[2]'s missing one
    expect(d.noDirectCommitBefore(EFF, (h) => h !== w20)).toBe(true);
    // An anchor this node does not hold is in no history it holds.
    certs.delete(w20);
    expect(d.noDirectCommitBefore(EFF, () => true)).toBe(true);
  });
});

describe("ordered history after restart", () => {
  test("the first eviction after restart keeps the most recent applied anchor ordered", () => {
    jest.useFakeTimers();
    process.env[ENV] = "5";
    const dag = initDAG({ dbPath: ":memory:" });
    const rows = fullDag(8);
    const { b } = makeBullshark(dag);
    feed(dag, b, rows, 6);
    const anchor = dag.getCertificate(b.detAppliedAnchors()[0].anchor);
    const restarted = makeBullshark(dag).b;
    expect(restarted.stats().orderedCertificates).toBe(17);

    // The next anchor brings the history to 25 certificates. Evict just one.
    const limit = jest.spyOn(CONSENSUS, "ORDERED_HASH_CACHE_SIZE", "get").mockReturnValue(24);
    try {
      feed(dag, restarted, rows, 8, 7);
      expect(restarted.stats().orderedCertificates).toBe(24);
      expect(restarted._walkAnchoredCertChain(anchor).certs).toHaveLength(0);
    } finally {
      limit.mockRestore();
    }
  });
});

describe("committee from the round before the activation", () => {
  function fakeDag(statusOf) {
    return {
      getCommitteeAtRound: () => ({ committee: NODES.map(id => ({ node_id: id })) }),
      getAllNodes: () => NODES.map(id => ({ node_id: id, status: statusOf(id) })),
      isRevoked: () => false,
    };
  }

  test("from R* - 1 the committee is exactly the committed rotation; before, today's registry filters it", () => {
    process.env[ENV] = "21";
    const dag = fakeDag((id) => (id === NODES[3] ? "suspended" : "active"));
    const before = participants.getActiveCommittee(dag, 19);
    const at = participants.getActiveCommittee(dag, 20);
    const after = participants.getActiveCommittee(dag, 25);
    expect(at).toEqual([...NODES].sort());
    expect(after).toEqual([...NODES].sort());
    expect(before).not.toContain(NODES[3]);
  });
});

describe("presence from the binding round", () => {
  const X = "tip://node/x";   // acks, never authors

  function credited(activation) {
    if (activation == null) delete process.env[ENV]; else process.env[ENV] = String(activation);
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    const byRound = fullDag(12);
    for (const certs of byRound) for (const c of certs) c.acknowledgments = [{ acker_node_id: NODES[1] }, { acker_node_id: X }];
    feed(dag, b, byRound);
    return new Set(dag.getRotationParticipation(0).map((p) => p.node_id));
  }

  test("a node that only acked earns no presence (which acks a certificate carries is its author's choice)", () => {
    const got = credited(1);
    expect(got.has(X)).toBe(false);
    for (const n of NODES) expect(got.has(n)).toBe(true);
  });

  test("before the activation an acker still earns presence (old rule unchanged)", () => {
    expect(credited(null).has(X)).toBe(true);
  });
});

describe("a snapshot whose boundary anchor was lifted", () => {
  // Raw anchor times fall after round 9, so every later anchor is lifted past the previous one; only round 9
  // carries a record, so the lifted anchors write no commit row a joiner could read the lift from.
  const ts = (r) => (r <= 9 ? T + r * 1000 : T + 9000 - r);
  const txs = (r, a) => (r === 9 && a === NODES[0] ? [{ tx_id: "t9" }] : []);

  function joinAt(live, byRound, boundary, lastAnchorTs) {
    const dag = initDAG({ dbPath: ":memory:" });
    for (let r = 1; r <= boundary; r++) for (const c of byRound[r]) dag.saveCertificate(c);
    for (const row of live.dag.getCommitsFromRound(0)) if (row.round <= boundary) dag.saveCommit(row);
    const { b } = makeBullshark(dag);
    b.alignToSnapshot(boundary, (boundary - 2) / 2 + 1, lastAnchorTs);
    b.resetBftTimeFloor();
    feed(dag, b, byRound, byRound.length - 1, boundary + 1);
    return b;
  }

  test("the joiner's next anchors get the same times as on a node that applied every anchor", () => {
    process.env[ENV] = "5";                          // W* = 2
    const byRound = fullDag(26, { ts: (r) => ts(r), txs });
    const dag = initDAG({ dbPath: ":memory:" });
    const { b: live } = makeBullshark(dag);
    feed(dag, live, byRound, 18);
    const boundary = live.lastCommittedRound();
    expect(boundary).toBe(18);
    const served = live.detLastAnchorTime();
    expect(served).toBeGreaterThan(ts(17));        // the boundary anchor was lifted
    feed(dag, live, byRound, 26, 19);
    const after = (b) => b.detAppliedAnchors().filter((a) => a.wave > 8).map((a) => `${a.wave}:${a.time}`);
    const joiner = joinAt({ dag }, byRound, boundary, served);
    expect(after(joiner).length).toBeGreaterThan(0);
    expect(after(joiner)).toEqual(after(live));
    // Control: a snapshot without the server's anchor time (the old header) gives other times.
    expect(after(joinAt({ dag }, byRound, boundary, 0))).not.toEqual(after(live));
  });

  // W* = 4. The anchors before it carry no records, so they leave no commit row, and the
  // first anchor under the rule has a time behind theirs.
  test("a restart or a snapshot just before the activation gives the first anchors the same times", () => {
    process.env[ENV] = "9";
    const byRound = fullDag(20, { ts: (r) => 1_790_000_000_000 + r * 1000 - (r === 9 ? 8000 : 0) });
    const times = (b) => b.detAppliedAnchors().map((a) => `${a.wave}:${a.time}`);
    const run = (how) => {
      const dag = initDAG({ dbPath: ":memory:" });
      let { b } = makeBullshark(dag);
      feed(dag, b, byRound, 8);
      if (how === "restart") ({ b } = makeBullshark(dag));
      if (how === "snapshot") return times(joinAt({ dag }, byRound, 8, b.detLastAnchorTime()));
      feed(dag, b, byRound, 20, 9);
      return times(b);
    };
    const straight = run("");
    expect(straight[0]).toBe(`4:${1_790_000_000_000 + 7000 + 1}`);
    expect(run("restart")).toEqual(straight);
    expect(run("snapshot")).toEqual(straight);
  });

  test("a stop between the writes, a store without the saved time and an anchor no longer stored resume at the same time", () => {
    process.env[ENV] = "9";
    const byRound = fullDag(20, { ts: (r) => 1_790_000_000_000 + r * 1000 - (r === 9 ? 8000 : 0) });
    const times = (change) => {
      const dag = initDAG({ dbPath: ":memory:" });
      let { b } = makeBullshark(dag);
      feed(dag, b, byRound, 8);
      change(dag);
      ({ b } = makeBullshark(dag));
      feed(dag, b, byRound, 20, 9);
      return b.detAppliedAnchors().map((a) => `${a.wave}:${a.time}`);
    };
    const straight = times(() => {});
    expect(straight[0]).toBe(`4:${1_790_000_000_000 + 7000 + 1}`);
    expect(times((d) => d.setConsensusMeta("det_prev_anchor_ts", 1_790_000_000_000 + 5000))).toEqual(straight);
    expect(times((d) => d.setConsensusMeta("det_prev_anchor_ts", ""))).toEqual(straight);
    expect(times((d) => d.setConsensusMeta("det_prev_anchor", "gone"))[0]).toBe(straight[0]);
  });

  test("before the activation a restarted node refuses the same old-rule anchor as one that ran throughout", () => {
    process.env[ENV] = "41";                         // the old rule throughout, no records before round 11
    const byRound = fullDag(14, {
      ts: (r) => 1_790_000_000_000 + r * 1000 - (r === 9 ? 8000 : 0),
      txs: (r, a) => (r >= 8 && a === NODES[0] ? [{ tx_id: `t${r}` }] : []),
    });
    const run = (restart) => {
      const dag = initDAG({ dbPath: ":memory:" });
      let m = makeBullshark(dag);
      feed(dag, m.b, byRound, 8);
      if (restart) m = makeBullshark(dag);
      feed(dag, m.b, byRound, 14, 9);
      return m.groups.map((g) => `${g.round}:${g.ids.join()}`);
    };
    expect(run(false).length).toBeGreaterThan(0);
    expect(run(false)[0].startsWith("10:")).toBe(false);
    expect(run(true)).toEqual(run(false));
  });

  test("before the activation a node reports no anchor time for a snapshot", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    feed(dag, b, fullDag(10));
    expect(b.detLastAnchorTime()).toBe(0);
  });
});

describe("an applied anchor and its cursor", () => {
  test("its records, presence, commit row and cursor are written in one transaction", () => {
    process.env[ENV] = "1";                          // every anchor under the rule
    const dag = initDAG({ dbPath: ":memory:" });
    let depth = 0;
    const outside = [];
    const run = dag.runInTransaction.bind(dag);
    dag.runInTransaction = (fn) => { depth++; try { return run(fn); } finally { depth--; } };
    for (const name of ["incrementRotationParticipation", "saveCommit"]) {
      const orig = dag[name].bind(dag);
      dag[name] = (...args) => { if (depth === 0) outside.push(name); return orig(...args); };
    }
    const meta = dag.setConsensusMeta.bind(dag);
    dag.setConsensusMeta = (k, v) => { if (depth === 0 && String(k).startsWith("det_last_")) outside.push(k); return meta(k, v); };
    const { b } = makeBullshark(dag);
    feed(dag, b, fullDag(16, { txs: (r, a) => (a === NODES[0] ? [{ tx_id: `t${r}` }] : []) }));
    expect(b.stats().deterministic.last_applied_wave).toBeGreaterThan(4);
    expect(outside).toEqual([]);
  });

  test("an anchor whose transaction fails is applied without its records, at the index and time it would have had", () => {
    process.env[ENV] = "5";                          // W* = 2
    const byRound = fullDag(24, { txs: (r, a) => (a === NODES[0] ? [{ tx_id: `t${r}` }] : []) });
    const run = (failAt) => {
      const dag = initDAG({ dbPath: ":memory:" });
      const { b, groups } = makeBullshark(dag);
      const tx = dag.runInTransaction.bind(dag);
      let calls = 0;
      let lost = null;
      dag.runInTransaction = (fn) => tx(() => {
        const mark = groups.length;
        const res = fn();
        // The COMMIT fails after the whole anchor ran: the store rolls back what it wrote.
        if (++calls === failAt) { lost = groups.splice(mark); throw new Error("disk I/O error"); }
        return res;
      });
      feed(dag, b, byRound);
      return {
        groups, lost,
        applied: b.detAppliedAnchors().map((x) => `${x.wave}:${x.index}:${x.time}`),
        index: b.stats().consensusIndex,
        failures: b.stats().metrics.det_apply_failures,
        floorLifts: b.stats().metrics.det_index_floor_lifts,
      };
    };
    const clean = run(0);
    const failed = run(3);
    expect(failed.failures).toBe(1);
    expect(failed.lost.length).toBe(1);
    expect(failed.groups).toEqual(clean.groups.filter((g) => g.round !== failed.lost[0].round));
    expect(failed.applied).toEqual(clean.applied);
    expect(failed.index).toBe(clean.index);
    expect(failed.floorLifts).toBe(0);
  });

  test("an error every node meets on an anchor does not stall the rule there", () => {
    process.env[ENV] = "5";                          // W* = 2
    const byRound = fullDag(24, { txs: (r, a) => (a === NODES[0] ? [{ tx_id: `t${r}` }] : []) });
    const run = (poison) => {
      const dag = initDAG({ dbPath: ":memory:" });
      const groups = [];
      const b = createBullshark({
        dag, getNodeIds: () => NODES,
        onOrderedTxs: (txs, round, ts) => {
          if (txs.some((t) => t.tx_id === poison)) throw new TypeError("Cannot read properties of null");
          groups.push({ round, ts, ids: txs.map((t) => t.tx_id) });
          return { committed: txs.length, dropped: 0 };
        },
      });
      feed(dag, b, byRound);
      return { groups, applied: b.detAppliedAnchors().map((x) => `${x.wave}:${x.index}:${x.time}`) };
    };
    const clean = run(null);
    const poisoned = run("t11");
    expect(poisoned.applied).toEqual(clean.applied);
    const at = clean.groups.find((g) => g.ids.includes("t11")).round;
    expect(poisoned.groups).toEqual(clean.groups.filter((g) => g.round !== at));
  });

  test("a restart after a snapshot whose boundary anchor is not stored does not resume from the old rule's last anchor", () => {
    process.env[ENV] = "9";                          // W* = 4: the old rule applies waves 0 to 3
    const leader19 = NODES[Math.floor((19 - 1) / 2) % NODES.length];
    const byRound = fullDag(26, {
      txs: (r, a) => (a === NODES[0] ? [{ tx_id: `t${r}` }] : []),
      skip: (r, a) => r === 19 && a === leader19,
    });
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    feed(dag, b, byRound, 8);
    expect(dag.getConsensusMeta("det_prev_anchor")).toBeTruthy();
    for (let r = 9; r <= 20; r++) for (const c of byRound[r]) dag.saveCertificate(c);   // the snapshot's certificates
    b.alignToSnapshot(20, 10);
    const { b: restarted, groups } = makeBullshark(dag);
    expect(restarted.lastCommittedRound()).toBe(20);
    feed(dag, restarted, byRound, 26, 21);
    expect(groups.length).toBeGreaterThan(0);
    expect(groups.flatMap((g) => g.ids).filter((id) => Number(id.slice(1)) <= 20)).toEqual([]);
  });

  test("a restart after a snapshot before the activation resumes from the snapshot's anchor, as a node that never restarted", () => {
    process.env[ENV] = "41";                         // the old rule throughout
    const byRound = fullDag(20, { txs: (r, a) => (a === NODES[0] ? [{ tx_id: `t${r}` }] : []) });
    const sdag = initDAG({ dbPath: ":memory:" });
    const straight = makeBullshark(sdag);
    feed(sdag, straight.b, byRound);
    const dag = initDAG({ dbPath: ":memory:" });
    const { b } = makeBullshark(dag);
    feed(dag, b, byRound, 8);
    for (let r = 9; r <= 12; r++) for (const c of byRound[r]) dag.saveCertificate(c);   // the snapshot's certificates
    b.alignToSnapshot(12, 6);
    const { b: restarted, groups } = makeBullshark(dag);
    expect(restarted.lastCommittedRound()).toBe(12);
    feed(dag, restarted, byRound, 20, 13);
    expect(groups).toEqual(straight.groups.filter((g) => g.round > 12));
  });

  describe("a restart before the rule applied its first anchor", () => {
    const byRound = fullDag(26, { txs: (r, a) => (a === NODES[0] ? [{ tx_id: `t${r}` }] : []) });
    const NOTE = ["det_prev_anchor", "det_prev_anchor_round", "det_prev_anchor_ts"];
    const restarted = (before, meddle = () => {}) => {
      const dag = initDAG({ dbPath: ":memory:" });
      const first = makeBullshark(dag);
      feed(dag, first.b, byRound, before);
      for (const c of byRound[before + 1]) dag.saveCertificate(c);   // sealed after the last anchor
      const at = meddle(dag, first.b) || before;
      const { b, groups } = makeBullshark(dag);
      feed(dag, b, byRound, 26, at + 1);
      return first.groups.concat(groups);
    };
    const straight = () => restarted(26 - 1);
    beforeEach(() => { process.env[ENV] = "17"; });

    test("leaves out nothing that was sealed after the last anchor", () => {
      const all = straight();
      expect(restarted(8)).toEqual(all);
      expect(restarted(8, (dag) => { dag.setConsensusMeta("last_consensus_index", 30); })).toHaveLength(all.length);   // an anchor that waited long
      expect(restarted(1)).toEqual(all);                              // no anchor yet
      expect(restarted(0)).toEqual(all);
    });

    test("goes on from the last commit row when its anchor was not noted", () => {
      const all = straight();
      expect(restarted(8, (dag, b) => {
        const note = NOTE.map((k) => dag.getConsensusMeta(k));
        feed(dag, b, byRound, 12, 9);
        NOTE.forEach((k, i) => dag.setConsensusMeta(k, note[i]));
        return 12;
      })).toEqual(all);
    });
  });
});
