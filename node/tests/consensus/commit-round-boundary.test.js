/**
 * @file tests/consensus/commit-round-boundary.test.js
 * The first active anchor can name a short-parent certificate from the old rule.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { initCrypto, generateMLDSAKeypair, computeTxId } = require("../../../shared/crypto");
const { CONSENSUS } = require("../../../shared/protocol-constants");
const { nowMs } = require("../../../shared/time");
const { historyDigest } = require("../../src/consensus/history-digest");
const R = 3;
const { initDAG } = require("../../src/dag");
const { createBullshark } = require("../../src/consensus/bullshark");
const { createNarwhal } = require("../../src/consensus/narwhal");
const { createMempool } = require("../../src/consensus/mempool");
const { createBatch, createBatchAck, createCertificate, computeQuorum } = require("../../src/consensus/certificate");
const { serializeCertificate } = require("../../src/consensus/certificate-codec");
const { loadTypes, encode } = require("../../src/network/proto");

const members = ["a", "b", "c", "d", "e"].map(id => `tip://node/${id}`);
const [A, B, C, D, E] = members;
const quorum = computeQuorum(members.length);
const T = CONSENSUS.BFT_TIME_GENESIS_MS + 60_000;
const keys = new Map();
const receivers = [];

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
  for (const id of members) keys.set(id, generateMLDSAKeypair());
});

beforeEach(() => {
  jest.useFakeTimers({ now: T - 1000 });
  // Replay only: the receivers wait for nobody.
  jest.spyOn(CONSENSUS, "PARENT_WAIT_MS", "get").mockReturnValue(0);
  jest.replaceProperty(process, "env", {
    ...process.env, TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND: String(R),
  });
});

afterEach(() => {
  for (const { narwhal, dag } of receivers.splice(0)) { narwhal.stop(); dag.close(); }
  jest.restoreAllMocks();
  jest.useRealTimers();
});

// Use the wire path so the receiver checks the certificate round and the actual parents.
// Each batch has one distinct marker to make the two ordered groups observable.
function certificate(author, round, parents = []) {
  const key = keys.get(author).privateKey;
  const tx = {
    tx_type: "REGISTER_IDENTITY", timestamp: nowMs(), data: { tip_id: `${author}/${round}` },
    prev: [], signature: "00",
  };
  tx.tx_id = computeTxId(tx);
  const batch = createBatch(round, author, [tx], key, parents.map(p => p.hash));
  const acks = members.slice(0, quorum).map(id =>
    createBatchAck(batch.hash, id, nowMs(), keys.get(id).privateKey));
  return createCertificate(round, author, batch, acks, parents.map(p => p.hash), key);
}

function receiver(nodeId) {
  const own = generateMLDSAKeypair();
  const dag = initDAG({ inMemory: true });
  const groups = [];
  const bullshark = createBullshark({
    dag, getNodeIds: () => members,
    onOrderedTxs(txs, round) {
      for (const tx of txs) dag.addTx(tx);
      groups.push({ round, ids: txs.map(tx => tx.tx_id) });
      return { committed: txs.length, dropped: 0 };
    },
  });
  const narwhal = createNarwhal({
    dag, mempool: createMempool(dag, { nodeId }),
    network: {
      TOPICS: { MEMPOOL: "tip/mempool", CERTIFICATES: "tip/certificates", CONSENSUS: "tip/consensus" },
      publish() {},
    },
    config: { nodeId, nodeRegisteredId: nodeId, nodePrivateKey: own.privateKey, nodePublicKey: own.publicKey },
    getNodeKey: id => keys.get(id)?.publicKey,
    getNodeCount: () => members.length, getCommittee: () => members,
    onCommit: bullshark.onRoundComplete,
    onCertSaved: cert => bullshark.onCertSaved(cert.hash),
  });
  // Replay only. Moving the fake clock does not run local production timers.
  narwhal.start();
  receivers.push({ narwhal, dag });
  async function receive(...certs) {
    for (const cert of certs) {
      await narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(cert)));
    }
  }
  return { dag, groups, bullshark, narwhal, receive };
}

test.each([
  { offset: 0, anchorFirst: false, aligned: false, splitVote: false },
  { offset: 1, anchorFirst: true, aligned: false, splitVote: false },
  { offset: 0, anchorFirst: false, aligned: true, splitVote: false },
  { offset: 1, anchorFirst: true, aligned: true, splitVote: false },
  { offset: 0, anchorFirst: false, aligned: true, splitVote: true },
  { offset: 1, anchorFirst: true, aligned: true, splitVote: true },
])("T+$offset ms, anchor first=$anchorFirst, same prior commit=$aligned, split votes=$splitVote",
  async ({ offset, anchorFirst, aligned, splitVote }) => {
    const x = receiver("x");
    const y = receiver("y");
    const r1 = members.map(id => certificate(id, 1));
    const [a1, b1, c1, d1, e1] = r1;
    await x.receive(a1, b1, c1);
    await y.receive(c1, b1, a1);

    // A2 has only A1. D2 is the only vote that misses A1.
    jest.setSystemTime(T - 1);
    const a2 = certificate(A, 2, [a1]);
    const b2 = certificate(B, 2, r1);
    const c2 = certificate(C, 2, r1);
    const d2 = certificate(D, 2, r1.slice(1));
    const e2 = certificate(E, 2, r1);
    expect(quorum).toBe(4);
    expect(a2.timestamp).toBe(T - 1);
    expect(a2.parent_hashes).toEqual([a1.hash]);
    await x.receive(a2);
    expect(x.dag.getCertificate(a2.hash)).toBeTruthy();

    jest.setSystemTime(T + offset);
    const r3 = [A, B, C, D].map(id => certificate(id, 3, [a2, b2, c2, d2]));
    const [a3, b3, c3, d3] = r3;
    expect(b3.timestamp).toBe(T + offset);
    expect(b3.parent_hashes).toHaveLength(quorum);
    expect(b3.parent_hashes).toContain(a2.hash);

    // X has four votes for A1. Y initially has three. Only the timing of E2
    // differs between the original schedule and the matching-history control.
    await x.receive(d1, e1, b2, c2, e2, d2, ...r3);
    await y.receive(e1, d1, d2, c2, b2);
    if (anchorFirst) {
      await y.receive(b3);
      expect(y.narwhal.stats().metrics.certs_parked).toBe(1);
      expect(y.dag.getCertificate(b3.hash)).toBeFalsy();
    }
    await y.receive(a2);
    if (aligned) await y.receive(e2);
    if (!anchorFirst) await y.receive(b3);
    expect(y.dag.getCertificate(b3.hash)).toBeTruthy();
    await y.receive(d3, c3, a3);
    expect(x.groups.map(g => g.round)).toEqual([2]);
    expect(y.groups.map(g => g.round)).toEqual(aligned ? [2] : []);
    const history = (n, to) => historyDigest(n.dag, 1, to).digest;
    const sameBefore = history(x, 2) === history(y, 2);
    expect(sameBefore).toBe(aligned);

    // Two of four votes name B3 in the threshold control. The new rule
    // needs two of five committee members. The old rule needs four.
    if (splitVote) {
      const e3 = certificate(E, 3, [a2, b2, c2, d2]);
      await x.receive(e3);
      await y.receive(e3);
      r3.push(e3);
    }
    jest.setSystemTime(T + 1000);
    const r4 = [A, B, C, D].map((id, i) =>
      certificate(id, 4, splitVote && i > 1 ? r3.filter(c => c !== b3) : r3));
    expect(r4.filter(c => c.parent_hashes.includes(b3.hash))).toHaveLength(splitVote ? 2 : 4);
    await x.receive(...r4);
    await y.receive(...r4.slice().reverse());
    if (!aligned) await y.receive(e2);

    const expected = [r1, [a2, b2, c2, d2, e2], r3, r4];
    for (const n of [x, y]) {
      expected.forEach((certs, i) => {
        expect(n.dag.getCertificatesByRound(i + 1).map(c => c.hash).sort())
          .toEqual(certs.map(c => c.hash).sort());
      });
    }
    const left = x.dag.getCommit(4), right = y.dag.getCommit(4);
    const summary = (n) => n.groups.map(g => [g.round, g.ids.length]);
    const event = {
      offset, anchorFirst, aligned, splitVote, sameBefore, x: summary(x), y: summary(y),
      sameOrder: x.groups.flatMap(g => g.ids).join(",") === y.groups.flatMap(g => g.ids).join(","),
      sameHistory: history(x, 4) === history(y, 4),
      sameAnchor: !!left && !!right && left.anchor_cert_hash === right.anchor_cert_hash,
      sameTxRoot: !!left && !!right && left.txs_merkle_root === right.txs_merkle_root,
      sameStateRoot: !!left && !!right && left.state_merkle_root === right.state_merkle_root,
      indices: [left?.consensus_index, right?.consensus_index],
    };
    // Compare after every certificate has been delivered to both receivers.
    expect(x.groups.map(g => g.round)).toEqual([2, 4]);
    expect(event).toMatchObject({ sameOrder: true, sameAnchor: true, sameStateRoot: true, indices: [2, 2] });
    if (!aligned) {
      // Known limit: the rule cannot undo what the old rule committed differently before R*. Y never
      // committed A1 alone, so A1's record rides in Y's round-4 group: same order and state, other history.
      expect(y.groups.map(g => [g.round, g.ids.length])).toEqual([[4, 10]]);
      expect(event.sameHistory).toBe(false);
      return;
    }
    expect(y.groups.map(g => g.round)).toEqual([2, 4]);
    for (const n of [x, y]) {
      expect(n.bullshark.stats().consensusIndex).toBe(2);
      expect(n.dag.getCommit(2)).toMatchObject({ anchor_cert_hash: a1.hash, consensus_index: 1 });
      expect(n.dag.getCommit(4)).toMatchObject({ anchor_cert_hash: b3.hash, consensus_index: 2 });
    }
    expect(event.sameHistory).toBe(true);
    expect(y.groups).toEqual(x.groups);
    const ids = certs => certs.map(c => c.batch.txs[0].tx_id);
    expect(x.groups[0].ids).toEqual(ids([a1]));
    expect(x.groups[1].ids).toEqual(ids([b1, c1, d1, e1, a2, b2, c2, d2, b3]));
    for (const round of [2, 4]) {
      const row = x.dag.getCommit(round);
      expect(row.txs_merkle_root).toBeTruthy();
      expect(row.state_merkle_root).toBeTruthy();
      expect(y.dag.getCommit(round).txs_merkle_root).toEqual(row.txs_merkle_root);
      expect(y.dag.getCommit(round).state_merkle_root).toEqual(row.state_merkle_root);
    }
  });

test("the same one-parent shape is accepted at round 2 and rejected at round 3", async () => {
  const x = receiver("x");
  const r1 = members.map(id => certificate(id, 1));
  await x.receive(...r1);
  jest.setSystemTime(T);
  const legacy = certificate(A, R - 1, [r1[0]]);
  const others = [B, C, D].map(id => certificate(id, R - 1, r1));
  const delayed = certificate(E, R - 1, [r1[0]]);
  const short = certificate(A, R, [legacy]);
  const valid = certificate(B, R, [legacy, ...others]);
  expect(legacy.timestamp).toBe(short.timestamp);
  jest.setSystemTime(T + 1000);
  await x.receive(legacy, ...others);
  expect(x.dag.getCertificate(legacy.hash)).toBeTruthy();
  // A legacy certificate may first arrive after the receiver has advanced.
  expect(x.narwhal.currentRound()).toBe(R);
  await x.receive(delayed);
  expect(x.dag.getCertificate(delayed.hash)).toBeTruthy();
  await x.receive(valid);
  expect(x.dag.getCertificate(valid.hash)).toBeTruthy();
  const prior = x.narwhal.stats().metrics.certs_rejected_parents;
  await x.receive(short);
  expect(Boolean(x.dag.getCertificate(short.hash))).toBe(false);
  expect(prior).toBe(0);
  expect(x.narwhal.stats().metrics.certs_rejected_parents).toBe(1);
});
