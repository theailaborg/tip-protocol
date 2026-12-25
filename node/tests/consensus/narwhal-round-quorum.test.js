/**
 * @file tests/consensus/narwhal-round-quorum.test.js
 * @description Round advance, own-cert sealing, cert acceptance and batch requeue under a peer whose
 * certs land late, from the deterministic-commit activation and (where it differs) before it.
 * From PR 374 (Tushar Bhendarkar), with the activation keyed on the DAG round
 * (TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND) instead of a time.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");
const path = require("path");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair, shake256, computeTxId } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { serializeBatch, serializeBatchAck, serializeCertificate, deserializeCertificate, deserializeBatch } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

beforeAll(async () => {
  await initCrypto();
  await loadTypes();
});

const SELF = "tip://node/self";
const B = "tip://node/peerB";
const C = "tip://node/peerC";
const OUT = "tip://node/outsider";   // registered, not in the committee
// The activation round seen by the node under test: on from round 1, or never.
const ACTIVE = 1;
const LEGACY = null;
const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
afterEach(() => { delete process.env[ENV]; });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function build({ nodeCount = 3, activationMs = ACTIVE, seed, fetchCertificates, disk = false } = {}) {
  if (activationMs === LEGACY) delete process.env[ENV]; else process.env[ENV] = String(activationMs);
  const kp = { [SELF]: generateMLDSAKeypair(), [B]: generateMLDSAKeypair(), [C]: generateMLDSAKeypair(), [OUT]: generateMLDSAKeypair() };
  const dag = initDAG({ inMemory: true });
  const published = [];
  for (const id of [SELF, B, C, OUT]) {
    dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
  }
  dag.saveCommitteeRotation({
    rotation_number: 1, effective_round: 1,
    committee: [SELF, B, C].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
    prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-stale-round-certs", committed_at: 1767225600000,
  });
  const network = {
    TOPICS: { MEMPOOL: "tip/mempool", CERTIFICATES: "tip/certificates", CONSENSUS: "tip/consensus" },
    publish: (topic, buf) => { published.push({ topic, buf }); },
    authorizedPeers: () => ({ [B]: { publicKey: kp[B].publicKey }, [C]: { publicKey: kp[C].publicKey } }),
  };
  if (seed) seed({ dag, kp });
  const mempool = createMempool(disk ? dag : { dag });
  const narwhal = createNarwhal({
    dag, mempool, network,
    config: {
      nodeId: SELF, nodeRegisteredId: SELF, nodePrivateKey: kp[SELF].privateKey, nodePublicKey: kp[SELF].publicKey,
    },
    getNodeKey: (id) => dag.getNode(id)?.public_key || null,
    getNodeCount: () => nodeCount,
    getCommittee: (round) => getActiveCommittee(dag, round != null ? round : narwhal.currentRound()),
    onCommit: () => {},
    onCertSaved: () => {},
    fetchCertificates,
  });
  return { narwhal, dag, kp, mempool, published };
}

function makeCert(fx, round, author, ackers, parentHashes) {
  const batch = createBatch(round, author, [], fx.kp[author].privateKey, parentHashes);
  const acks = ackers.map((id) => createBatchAck(batch.hash, id, nowMs(), fx.kp[id].privateKey));
  return createCertificate(round, author, batch, acks, parentHashes, fx.kp[author].privateKey);
}

function peerCert(fx, round, author, ackers, parentHashes) {
  return encode("Certificate", serializeCertificate(makeCert(fx, round, author, ackers, parentHashes)));
}

// History a node already holds below the rounds under test (stored as-is, not re-validated).
function seedRound(fx, round) {
  return [B, C].map((id) => {
    const cert = makeCert(fx, round, id, [B, C], []);
    fx.dag.saveCertificate(cert);
    return cert.hash;
  });
}

// The previous round's certs, as any node that reached round r holds them.
async function deliverPreviousRound(fx, r) {
  const below = seedRound(fx, r - 2);
  await fx.narwhal.handleIncomingCertificate(peerCert(fx, r - 1, B, [B, C], below));
  await fx.narwhal.handleIncomingCertificate(peerCert(fx, r - 1, C, [C, B], below));
}

// This node's batch for `round` as it went out (from the activation it names
// parents chosen by the node, so the test reads it instead of rebuilding it).
function ownBatch(fx, round) {
  const mine = fx.published.filter((m) => m.topic === "tip/mempool")
    .map((m) => deserializeBatch(decode("Batch", m.buf))).filter((b) => b.author_node_id === SELF && b.round === round);
  return mine.length ? mine[mine.length - 1] : null;
}

function ackOwn(fx, round, acker) {
  const own = ownBatch(fx, round);
  expect(own).toBeTruthy();
  fx.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(createBatchAck(own.hash, acker, nowMs(), fx.kp[acker].privateKey))));
  return own;
}

async function advanceToNextRound(fx) {
  fx.narwhal.start();
  fx.narwhal.exitSyncMode(999);
  await sleep(50);
  const r = fx.narwhal.currentRound();
  await deliverPreviousRound(fx, r);
  const prev = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
  await sleep(20);
  if (!ownBatch(fx, r)) {
    // Before the activation the node's first batch went out before its parents.
    fx.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(createBatchAck(createBatch(r, SELF, [], fx.kp[SELF].privateKey).hash, B, nowMs(), fx.kp[B].privateKey))));
  } else {
    ackOwn(fx, r, B);
  }
  await sleep(20);
  expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeTruthy();
  await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, B, [B, SELF], prev));
  expect(fx.narwhal.currentRound()).toBe(r + 1);
  return r;
}

describe("narwhal: the votes floor is stored before votes_seen rows are pruned", () => {
  const watch = (fx) => {
    const seen = [];
    const prune = fx.dag.pruneVotesSeenBefore.bind(fx.dag);
    fx.dag.pruneVotesSeenBefore = (cutoff) => { seen.push({ cutoff, floor: Number(fx.dag.getConsensusMeta("narwhal_votes_floor") || 0) }); return prune(cutoff); };
    return seen;
  };

  test("from the activation each prune finds the floor already at its cutoff", async () => {
    const fx = build();
    const seen = watch(fx);
    await advanceToNextRound(fx);
    expect(seen.length).toBeGreaterThan(0);
    for (const p of seen) expect(p.floor).toBeGreaterThanOrEqual(p.cutoff);
    fx.narwhal.stop();
  }, 10000);

  test("before the activation no floor is stored (old rule unchanged)", async () => {
    const fx = build({ activationMs: LEGACY });
    const seen = watch(fx);
    await advanceToNextRound(fx);
    expect(seen.length).toBeGreaterThan(0);
    expect(fx.dag.getConsensusMeta("narwhal_votes_floor")).toBeFalsy();
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: round quorum counts only certs of the current round", () => {
  test("one peer cert for the new round does not advance it on the previous round's certs", async () => {
    const fx = build();
    const r = await advanceToNextRound(fx);
    const parents = fx.dag.getCertificatesByRound(r).map((c) => c.hash);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, C, [C, B], parents));
    expect(fx.dag.getCertificatesByRound(r + 1)).toHaveLength(1);
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    fx.narwhal.stop();
  }, 10000);

  test("control: a quorum of new-round certs does advance it", async () => {
    const fx = build();
    const r = await advanceToNextRound(fx);
    const parents = fx.dag.getCertificatesByRound(r).map((c) => c.hash);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, C, [C, B], parents));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, B, [B, C], parents));
    expect(fx.narwhal.currentRound()).toBe(r + 2);
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: only committee certs count toward the round quorum", () => {
  async function outsiderPlusOne(fx) {
    const r = await advanceToNextRound(fx);
    const parents = fx.dag.getCertificatesByRound(r).map((c) => c.hash);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, OUT, [C, B], parents));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, C, [C, B], parents));
    expect(fx.dag.getCertificatesByRound(r + 1)).toHaveLength(2);
    return r;
  }

  test("a cert from a registered node outside the committee does not advance the round", async () => {
    const fx = build();
    const r = await outsiderPlusOne(fx);
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    fx.narwhal.stop();
  }, 10000);

  test("the round rules start one round before the activation round (R* - 1 counts committee certs only)", async () => {
    const fx = build({ activationMs: LEGACY });
    const r = await advanceToNextRound(fx);
    // r is even here; R* = r + 3 (odd), so r + 2 = R* - 1 already runs the round rules
    // while r + 1 still runs the old ones.
    expect(r % 2).toBe(0);
    process.env[ENV] = String(r + 3);
    const p1 = fx.dag.getCertificatesByRound(r).map((c) => c.hash);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, C, [C, B], p1));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, B, [B, C], p1));
    expect(fx.narwhal.currentRound()).toBe(r + 2);
    const p2 = fx.dag.getCertificatesByRound(r + 1).map((c) => c.hash);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 2, OUT, [C, B], p2));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 2, C, [C, B], p2));
    expect(fx.dag.getCertificatesByRound(r + 2)).toHaveLength(2);
    expect(fx.narwhal.currentRound()).toBe(r + 2);
    fx.narwhal.stop();
  }, 10000);

  test("before the activation the outsider's cert still counts (old rule unchanged)", async () => {
    const fx = build({ activationMs: LEGACY });
    const r = await outsiderPlusOne(fx);
    expect(fx.narwhal.currentRound()).toBe(r + 2);
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: own cert needs a quorum of previous-round parents", () => {
  test("a proposer omits a pulled certificate found short when its last parent arrives", async () => {
    const { createSyncHandler } = require("../../src/sync/sync-handler");
    const { createStreamPair } = require("../helpers/stream-pair");
    const { createCertGate } = require("../../src/consensus/cert-gate");
    const { parentQuorumRefusal } = require("../../src/consensus/parent-quorum");
    const fx = build({ activationMs: 3 });
    const { dag, narwhal } = fx;
    const remote = initDAG({ inMemory: true });
    const committeeAt = (round) => getActiveCommittee(dag, round);
    const gate = createCertGate({ getCommittee: committeeAt, getNodeKey: (id) => fx.kp[id].publicKey });
    const admitCert = (cert) => parentQuorumRefusal(cert, { getCertificate: (h) => dag.getCertificate(h), committeeAt });
    try {
      const quorum = [SELF, B];
      const storedRound = (round, parents) => quorum.map((id) => {
        const cert = makeCert(fx, round, id, quorum, parents);
        dag.saveCertificate(cert);
        return cert.hash;
      });
      const previous = storedRound(2, storedRound(1, []));
      const valid = storedRound(3, previous);

      // Two distinct hashes can pass admission before both rounds are known.
      const late = makeCert(fx, 1, C, quorum, []);
      const pulled = makeCert(fx, 3, C, quorum, [previous[0], late.hash]);
      remote.saveCertificate(pulled);
      const { client, server } = createStreamPair();
      const peer = createSyncHandler({ dag: remote, network: { handle: () => {} }, verifyCert: gate.verify });
      const local = createSyncHandler({
        dag, network: { handle: () => {}, openStream: async () => client },
        verifyCert: gate.verify, admitCert,
      });
      expect(dag.getCertificate(late.hash)).toBeFalsy();
      const [result] = await Promise.all([
        local.syncFromPeer("peer", { fromRound: 3 }), peer.handleIncomingSync(server, "peer"),
      ]);
      expect(result.imported).toBe(1);
      const stored = dag.getCertificate(pulled.hash);
      expect(stored).toBeTruthy();
      expect(admitCert(stored)).toBeNull();

      // The late parent is from round 1, leaving only one from round 2.
      dag.saveCertificate(late);
      expect(admitCert(stored)).toMatch(/fewer than a quorum/);
      jest.useFakeTimers();
      narwhal.start();
      narwhal.exitSyncMode(3);
      jest.advanceTimersByTime(0);
      const batch = ownBatch(fx, 4);
      expect(batch).toBeTruthy();
      expect(batch.parent_hashes).not.toContain(pulled.hash);
      expect([...batch.parent_hashes].sort()).toEqual([...valid].sort());
    } finally {
      narwhal.stop();
      jest.useRealTimers();
      remote.close();
      dag.close();
    }
  });

  test("a fast-forwarded node holds its batch until the previous round's certs arrive, then seals on them", async () => {
    const fx = build();
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    // From the activation the batch names its parents, so it is not made without a quorum of them.
    expect(ownBatch(fx, r)).toBeNull();
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeFalsy();

    await deliverPreviousRound(fx, r);
    await sleep(20);
    const own = ackOwn(fx, r, B);
    expect(own.parent_hashes).toHaveLength(2);
    await sleep(20);
    const cert = fx.dag.getCertificateByAuthorRound(SELF, r);
    expect(cert).toBeTruthy();
    expect([...cert.parent_hashes].sort()).toEqual([...own.parent_hashes].sort());
    fx.narwhal.stop();
  }, 10000);

  test("without a parent quorum it makes no batch and never seals, not even after the round timer", async () => {
    const fx = build();
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    await sleep(2300);
    expect(ownBatch(fx, r)).toBeNull();
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeFalsy();
    expect(fx.narwhal.stats().metrics.seals_waiting_parents).toBeGreaterThan(0);
    fx.narwhal.stop();
  }, 10000);

  test("before the activation it seals at once on whatever parents it holds (old rule unchanged)", async () => {
    const fx = build({ activationMs: LEGACY });
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    const own = createBatch(r, SELF, [], fx.kp[SELF].privateKey);
    fx.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(createBatchAck(own.hash, B, nowMs(), fx.kp[B].privateKey))));
    await sleep(20);
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeTruthy();
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: a peer cert needs a quorum of previous-round committee parents", () => {
  async function thinPeerCert(fx) {
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    const below = seedRound(fx, r - 2);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r - 1, B, [B, C], [below[0]]));
    return fx.dag.getCertificateByAuthorRound(B, r - 1);
  }

  test("a cert on a single parent is refused", async () => {
    const fx = build();
    expect(await thinPeerCert(fx)).toBeFalsy();
    expect(fx.narwhal.stats().metrics.certs_rejected_parents).toBe(1);
    fx.narwhal.stop();
  }, 10000);

  test("before the activation the same cert is accepted (old rule unchanged)", async () => {
    const fx = build({ activationMs: LEGACY });
    expect(await thinPeerCert(fx)).toBeTruthy();
    fx.narwhal.stop();
  }, 10000);
});

function testTx(i) {
  const body = { tx_type: "REGISTER_CONTENT", timestamp: 1767225600000 + i, prev: [], data: { ctid: `tip://content/requeue-${i}`, content_hash: shake256(`requeue-${i}`), seq: i } };
  body.tx_id = computeTxId(body);
  return body;
}

describe("narwhal: a node that fast-forwards without parents keeps its txs", () => {
  test("its txs stay in the mempool while it has no parents, and go into its first batch once it has them", async () => {
    const fx = build();
    const tx = testTx(2);
    expect(fx.mempool.add(tx).added).toBe(true);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    // No parent quorum: no batch, so nothing is drained from the mempool.
    expect(ownBatch(fx, r)).toBeNull();
    expect(fx.mempool.has(tx.tx_id)).toBe(true);

    // A peer batch one round ahead names no parents this node holds: it does not move the node.
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r + 1, B, [], fx.kp[B].privateKey, []))));
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(r);
    expect(ownBatch(fx, r)).toBeNull();
    expect(fx.mempool.has(tx.tx_id)).toBe(true);

    // Its parents arrive: the batch goes out with the tx in it.
    await deliverPreviousRound(fx, r);
    await sleep(20);
    const next = ownBatch(fx, r);
    expect(next.txs.map((t) => t.tx_id)).toEqual([tx.tx_id]);
    expect(next.parent_hashes).toHaveLength(2);
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: adopting an existing own cert never drops the new batch's txs", () => {
  test("txs of a batch superseded by an already-sealed own cert go back to the mempool", async () => {
    const fx = build();
    const tx = testTx(1);
    expect(fx.mempool.add(tx).added).toBe(true);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(20);
    const mine = ownBatch(fx, r);
    expect(mine.txs.map((t) => t.tx_id)).toEqual([tx.tx_id]);
    expect(fx.mempool.has(tx.tx_id)).toBe(false);

    // A late seal already put an earlier batch under this round's label.
    const earlier = createBatch(r - 1, SELF, [], fx.kp[SELF].privateKey, []);
    const acks = [SELF, B].map((id) => createBatchAck(earlier.hash, id, nowMs(), fx.kp[id].privateKey));
    // Stored as such a seal left it (its batch is labelled with the earlier round).
    fx.dag.saveCertificate({ ...createCertificate(r - 1, SELF, earlier, acks, [], fx.kp[SELF].privateKey), round: r });

    fx.narwhal.handleIncomingAck(encode("BatchAck", serializeBatchAck(createBatchAck(mine.hash, B, nowMs(), fx.kp[B].privateKey))));
    await sleep(20);
    expect(fx.mempool.has(tx.tx_id)).toBe(true);
    fx.narwhal.stop();
  }, 10000);
});

// A restart mid-round left round R with one committee cert while every node moved on to R + 1 (test cluster,
// 2026-11-09): nobody could seal R + 1 and nobody went back to fill R.
describe("narwhal: a node joins no later than one past the newest round with a parent quorum", () => {
  const R = 1000;

  function hole({ dag, kp }) {
    const fx = { dag, kp };
    const below = seedRound(fx, R - 2);
    const prev = [B, C].map((id) => {
      const cert = makeCert(fx, R - 1, id, [B, C], below);
      dag.saveCertificate(cert);
      return cert.hash;
    });
    dag.saveCertificate(makeCert(fx, R, B, [B, C], prev));
  }

  function ackOwnBatch(fx, round) {
    ackOwn(fx, round, C);
  }

  test("on start it joins the short round, seals on its parents and completes it", async () => {
    const fx = build({ seed: hole });
    fx.narwhal.start();
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(R);
    ackOwnBatch(fx, R);
    await sleep(20);
    const cert = fx.dag.getCertificateByAuthorRound(SELF, R);
    expect(cert).toBeTruthy();
    expect(cert.parent_hashes).toHaveLength(2);
    expect(fx.narwhal.currentRound()).toBe(R + 1);
    fx.narwhal.stop();
  }, 10000);

  test("after a sync it joins the short round, not one past the peer's head", async () => {
    const fx = build({ seed: hole });
    fx.narwhal.enterSyncMode();
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(R);
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(R);
    fx.narwhal.stop();
  }, 10000);

  test("a peer batch one round ahead does not pull it past the short round", async () => {
    const fx = build({ seed: hole });
    fx.narwhal.start();
    await sleep(50);
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(R + 1, B, [], fx.kp[B].privateKey, []))));
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(R);
    expect(fx.narwhal.stats().metrics.fast_forwards).toBe(0);
    fx.narwhal.stop();
  }, 10000);

  test("a peer batch claiming a far-future round does not move it, and its own round still completes", async () => {
    const fx = build();
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(20);
    const before = fx.narwhal.stats().metrics.fast_forwards;
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r + 1000, B, [], fx.kp[B].privateKey, []))));
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(r);
    expect(fx.narwhal.stats().metrics.fast_forwards).toBe(before);
    ackOwn(fx, r, B);
    await sleep(20);
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeTruthy();
    fx.narwhal.stop();
  }, 10000);

  test("before the activation a peer batch ahead still fast-forwards it (old rule unchanged)", async () => {
    const fx = build({ activationMs: LEGACY });
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r + 5, B, [], fx.kp[B].privateKey))));
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(r + 5);
    fx.narwhal.stop();
  }, 10000);

  test("control: with a full previous round it still joins one past the DAG head", async () => {
    const fx = build({
      seed: ({ dag, kp }) => {
        const f = { dag, kp };
        const below = seedRound(f, R - 1);
        for (const id of [B, C]) dag.saveCertificate(makeCert(f, R, id, [B, C], below));
      },
    });
    fx.narwhal.start();
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(R + 1);
    fx.narwhal.stop();
  }, 10000);

  test("before the activation it joins one past the DAG head (old rule unchanged)", async () => {
    const fx = build({ activationMs: LEGACY, seed: hole });
    fx.narwhal.start();
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(R + 1);
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: from the binding round a node waits for its own certificate before leaving the round", () => {
  const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
  afterEach(() => jest.restoreAllMocks());

  // Both peers certify round r before this node's acks come back (a member one round trip from the quorum).
  async function peersCertifyFirst(fx) {
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(20);
    expect(ownBatch(fx, r)).toBeTruthy();
    const prev = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, B, [B, C], prev));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, C, [C, B], prev));
    return r;
  }

  test("acks that come back after the peers' quorum still seal its batch in its own round", async () => {
    const fx = build();
    const tx = testTx(31);
    expect(fx.mempool.add(tx).added).toBe(true);
    const r = await peersCertifyFirst(fx);
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(r);
    ackOwn(fx, r, B);
    await sleep(20);
    const own = fx.dag.getCertificateByAuthorRound(SELF, r);
    expect(own).toBeTruthy();
    expect(own.batch.txs.map((t) => t.tx_id)).toEqual([tx.tx_id]);
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    expect(fx.narwhal.stats().metrics.my_batches_uncertified).toBe(0);
    fx.narwhal.stop();
  }, 10000);

  test("the wait runs out after PARENT_WAIT_MS: the round moves on, its records go back, the next rounds do not wait", async () => {
    jest.spyOn(CONSENSUS, "PARENT_WAIT_MS", "get").mockReturnValue(150);
    const fx = build();
    const tx = testTx(32);
    expect(fx.mempool.add(tx).added).toBe(true);
    const r = await peersCertifyFirst(fx);
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(r);
    await sleep(200);
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeFalsy();
    expect(fx.narwhal.stats().metrics.own_cert_waits_expired).toBe(1);

    await sleep(CONSENSUS.BATCH_WAIT_MS + 100);
    expect(ownBatch(fx, r + 1).txs.map((t) => t.tx_id)).toEqual([tx.tx_id]);
    const prev = [B, C].map((id) => fx.dag.getCertificateByAuthorRound(id, r).hash);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, B, [B, C], prev));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r + 1, C, [C, B], prev));
    await sleep(20);
    expect(fx.narwhal.currentRound()).toBe(r + 2);
    fx.narwhal.stop();
  }, 10000);

  test("a peer batch of the next round does not move it while it waits for its own certificate", async () => {
    const fx = build();
    const r = await peersCertifyFirst(fx);
    const parents = [B, C].map((id) => fx.dag.getCertificateByAuthorRound(id, r).hash);
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r + 1, B, [], fx.kp[B].privateKey, parents))));
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(r);
    expect(fx.narwhal.stats().metrics.fast_forwards).toBe(0);
    ackOwn(fx, r, B);
    await sleep(20);
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeTruthy();
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    fx.narwhal.stop();
  }, 10000);

  test("a resync past its round ends the wait: a later peer batch moves it at once", async () => {
    const fx = build();
    const r = await peersCertifyFirst(fx);
    const atR = [B, C].map((id) => fx.dag.getCertificateByAuthorRound(id, r).hash);
    const r1 = [B, C].map((id) => { const c = makeCert(fx, r + 1, id, [B, C], atR); fx.dag.saveCertificate(c); return c.hash; });
    fx.narwhal.enterSyncMode();
    fx.narwhal.exitSyncMode(r + 1);
    expect(fx.narwhal.currentRound()).toBe(r + 2);
    const r2 = [B, C].map((id) => { const c = makeCert(fx, r + 2, id, [B, C], r1); fx.dag.saveCertificate(c); return c.hash; });
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r + 3, B, [], fx.kp[B].privateKey, r2))));
    await sleep(20);
    expect(fx.narwhal.stats().metrics.fast_forwards_held_for_own_cert).toBe(0);
    expect(fx.narwhal.currentRound()).toBe(r + 3);
    fx.narwhal.stop();
  }, 10000);

  test("a deferred certificate save restarts the round in place and keeps the wait", async () => {
    const fx = build();
    const r = await peersCertifyFirst(fx);
    const save = fx.dag.saveCertificate.bind(fx.dag);
    let busy = true;
    jest.spyOn(fx.dag, "saveCertificate").mockImplementation((c) => {
      if (busy && c.author_node_id === SELF && c.round === r) { busy = false; throw new Error("database connection is busy"); }
      return save(c);
    });
    ackOwn(fx, r, B);
    await sleep(250);                                  // _beginRound ran again in round r
    expect(busy).toBe(false);
    const parents = [B, C].map((id) => fx.dag.getCertificateByAuthorRound(id, r).hash);
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r + 1, B, [], fx.kp[B].privateKey, parents))));
    await sleep(50);
    expect(fx.narwhal.currentRound()).toBe(r);
    expect(fx.narwhal.stats().metrics.fast_forwards_held_for_own_cert).toBeGreaterThan(0);
    ackOwn(fx, r, B);
    await sleep(50);
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeTruthy();
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    fx.narwhal.stop();
  }, 10000);

  test("it waits for a member whose previous-round batch it signed, with no certificate of it two rounds back", async () => {
    const fx = build();
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    // C rejoined late: no certificate of it at r - 2, but this node signed its batch of r - 1.
    const below = [B, SELF].map((id) => { const c = makeCert(fx, r - 2, id, [B, SELF], []); fx.dag.saveCertificate(c); return c.hash; });
    fx.dag.recordSeenVote(r - 1, C, "c-batch-of-r-1");
    fx.dag.saveCertificate(makeCert(fx, r - 1, SELF, [SELF, B], below));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r - 1, B, [B, SELF], below));
    await sleep(50);
    expect(ownBatch(fx, r)).toBeNull();
    const late = makeCert(fx, r - 1, C, [C, B], below);
    await fx.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(late)));
    await sleep(50);
    expect(ownBatch(fx, r).parent_hashes).toContain(late.hash);
    expect(fx.narwhal.stats().metrics.batches_waiting_late_parent).toBe(1);
    fx.narwhal.stop();
  }, 10000);

  test("the round's quorum comes while a late parent is waited for: this node still has its batch in the round", async () => {
    const fx = build();
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    let below = [B, SELF].map((id) => { const c = makeCert(fx, r - 2, id, [B, SELF], []); fx.dag.saveCertificate(c); return c.hash; });
    fx.dag.recordSeenVote(r - 1, C, "c-batch-of-r-1");              // C is there, its certificate of r - 1 never comes
    fx.dag.saveCertificate(makeCert(fx, r - 1, SELF, [SELF, B], below));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r - 1, B, [B, SELF], below));
    await sleep(50);
    expect(ownBatch(fx, r)).toBeNull();
    below = [B, SELF].map((id) => fx.dag.getCertificateByAuthorRound(id, r - 1).hash);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, B, [B, C], below));
    await sleep(20);
    expect(ownBatch(fx, r)).toBeNull();                             // no quorum yet: it goes on waiting
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, C, [C, B], below));
    await sleep(20);
    expect(fx.narwhal.currentRound()).toBe(r);
    expect([...ownBatch(fx, r).parent_hashes].sort()).toEqual([...below].sort());
    ackOwn(fx, r, B);
    await sleep(20);
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeTruthy();
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    fx.narwhal.stop();
  }, 10000);

  // This node and B certified r - 1's parents; C is there, its certificate of r - 1 never comes, so a batch of r waits for it.
  async function lateParentAhead(fx) {
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    const below = [B, SELF].map((id) => { const c = makeCert(fx, r - 2, id, [B, SELF], []); fx.dag.saveCertificate(c); return c.hash; });
    fx.dag.recordSeenVote(r - 1, C, "c-batch-of-r-1");
    fx.dag.saveCertificate(makeCert(fx, r - 1, SELF, [SELF, B], below));
    const late = makeCert(fx, r - 1, B, [B, SELF], below);
    const parents = [late.hash, fx.dag.getCertificateByAuthorRound(SELF, r - 1).hash];
    return { r, late, parents };
  }

  test("the round's quorum is here before the parents are: no wait for a late parent, the batch goes out at once", async () => {
    const fx = build();
    const { r, late, parents } = await lateParentAhead(fx);
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, B, [B, C], parents));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, C, [C, B], parents));
    expect(ownBatch(fx, r)).toBeNull();                             // both wait for B's certificate of r - 1
    await fx.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(late)));
    await sleep(20);
    expect([...ownBatch(fx, r).parent_hashes].sort()).toEqual([...parents].sort());
    ackOwn(fx, r, B);
    await sleep(20);
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeTruthy();
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    fx.narwhal.stop();
  }, 10000);

  test("the next round's quorum is here before this node enters it: after the pause its batch goes out, with no wait for a late parent", async () => {
    // Six members, a quorum of 4: B, C, D and E go on without this node; F is there and its certificate of r never comes.
    const D = "tip://node/peerD", E = "tip://node/peerE", F = "tip://node/peerF", four = [B, C, D, E];
    const fx = build({ seed: ({ dag, kp }) => {
      for (const id of [D, E, F]) { kp[id] = generateMLDSAKeypair(); dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 }); }
      dag.saveCommitteeRotation({
        rotation_number: 2, effective_round: 2, committee: [SELF, ...four, F].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
        prev_rotation: 1, signer_node_ids: [], signatures: [], payload_hash: "six-members", committed_at: 1767225600000,
      });
    } });
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    const store = (round, ids, parents) => ids.map((id) => { const c = makeCert(fx, round, id, four, parents); fx.dag.saveCertificate(c); return c.hash; });
    const send = async (round, ids, parents) => {
      const certs = ids.map((id) => makeCert(fx, round, id, four, parents));
      for (const c of certs) await fx.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(c)));
      return certs.map((c) => c.hash);
    };
    const below = await send(r - 1, [...four, F], store(r - 2, [SELF, ...four, F], []));
    await sleep(2100);                                              // its own certificate of r - 1 is not there: no wait is left
    expect(ownBatch(fx, r)).toBeTruthy();
    fx.dag.recordSeenVote(r, F, "f-batch-of-r");
    const at = await send(r, four, below);
    expect(fx.narwhal.currentRound()).toBe(r);                      // held for its own certificate
    await send(r + 1, four, at);
    for (const id of [B, C, D]) ackOwn(fx, r, id);
    await sleep(20);
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    expect(ownBatch(fx, r + 1)).toBeNull();
    const { batches_waiting_late_parent } = fx.narwhal.stats().metrics;
    await sleep(CONSENSUS.BATCH_WAIT_MS + 150);
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    expect(ownBatch(fx, r + 1)).toBeTruthy();
    expect(fx.narwhal.stats().metrics.batches_waiting_late_parent).toBe(batches_waiting_late_parent);
    fx.narwhal.stop();
  }, 15000);

  test("before the activation the peers' quorum moves the round at once (old rule unchanged)", async () => {
    const fx = build({ activationMs: LEGACY });
    const r = await peersCertifyFirst(fx);
    await sleep(20);
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    expect(fx.dag.getCertificateByAuthorRound(SELF, r)).toBeFalsy();
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: a node outside the committee is waited for, but only shortly", () => {
  const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
  afterEach(() => jest.restoreAllMocks());
  const certsOut = (fx) => fx.published.filter((m) => m.topic === "tip/certificates").map((m) => deserializeCertificate(decode("Certificate", m.buf)));

  // The node signed the outsider's batch of r - 1, and has the members' certificates of r - 1 but not the outsider's.
  async function outsiderLate(fx, { signed = true } = {}) {
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(20);
    const r = fx.narwhal.currentRound();
    const below = seedRound(fx, r - 2);
    const batch = createBatch(r - 1, OUT, [], fx.kp[OUT].privateKey, below);
    if (signed) fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(batch)));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r - 1, B, [B, C], below));
    await fx.narwhal.handleIncomingCertificate(peerCert(fx, r - 1, C, [C, B], below));
    const late = createCertificate(r - 1, OUT, batch, [B, C].map((id) => createBatchAck(batch.hash, id, nowMs(), fx.kp[id].privateKey)), below, fx.kp[OUT].privateKey);
    return { r, late };
  }

  test("its late certificate is named by the next batch", async () => {
    const fx = build();
    const { r, late } = await outsiderLate(fx);
    await sleep(100);
    expect(ownBatch(fx, r)).toBeNull();
    await fx.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(late)));
    await sleep(20);
    expect(ownBatch(fx, r).parent_hashes).toContain(late.hash);
    // It made no batch in round r: the round after does not wait for it.
    const prev = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
    ackOwn(fx, r, B);
    await sleep(20);
    for (const [id, other] of [[B, C], [C, B]]) await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, id, [id, other], prev));
    await sleep(CONSENSUS.BATCH_WAIT_MS + 100);
    expect(ownBatch(fx, r + 1)).toBeTruthy();
    fx.narwhal.stop();
  }, 10000);

  test("without it the batch goes out after half a second, and the next rounds do not wait for that node", async () => {
    const fx = build();
    const { r } = await outsiderLate(fx);
    await sleep(350);
    expect(ownBatch(fx, r)).toBeNull();
    await sleep(300);
    expect(ownBatch(fx, r).parent_hashes).toHaveLength(2);
    // The outsider goes on making batches this node signs, and never shows a certificate.
    const prev = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r, OUT, [], fx.kp[OUT].privateKey, prev))));
    ackOwn(fx, r, B);
    await sleep(20);
    for (const [id, other] of [[B, C], [C, B]]) await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, id, [id, other], prev));
    expect(fx.narwhal.currentRound()).toBe(r + 1);
    await sleep(CONSENSUS.BATCH_WAIT_MS + 100);
    expect(ownBatch(fx, r + 1)).toBeTruthy();
    expect(fx.narwhal.stats().metrics.batches_waiting_late_parent).toBe(1);
    fx.narwhal.stop();
  }, 10000);

  const SECOND = "tip://node/outsider2";
  function second(fx) {
    fx.kp[SECOND] = generateMLDSAKeypair();
    fx.dag.saveNode({ node_id: SECOND, name: SECOND, public_key: fx.kp[SECOND].publicKey, status: "active", registered_at: 1767225600000 });
  }
  // The rest of round r, with a batch of each outsider in `outs` that this node signs; the batch of r + 1 is not out yet.
  async function finishRound(fx, r, outs) {
    const prev = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
    const batches = outs.map((id) => createBatch(r, id, [], fx.kp[id].privateKey, prev));
    for (const b of batches) fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(b)));
    ackOwn(fx, r, B);
    await sleep(20);
    for (const [id, other] of [[B, C], [C, B]]) await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, id, [id, other], prev));
    return batches.map((b) => createCertificate(r, b.author_node_id, b, [B, C].map((id) => createBatchAck(b.hash, id, nowMs(), fx.kp[id].privateKey)), prev, fx.kp[b.author_node_id].privateKey));
  }
  const waits = (fx) => fx.narwhal.stats().metrics.batches_waiting_late_parent;

  test("one that stays away does not cost another its place: that one is still waited for", async () => {
    const fx = build();
    second(fx);
    const { r } = await outsiderLate(fx);
    await sleep(650);
    expect(ownBatch(fx, r)).toBeTruthy();
    const [, late] = await finishRound(fx, r, [OUT, SECOND]);
    await sleep(CONSENSUS.BATCH_WAIT_MS + 150);
    expect(ownBatch(fx, r + 1)).toBeNull();
    await fx.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(late)));
    await sleep(20);
    expect(ownBatch(fx, r + 1).parent_hashes).toContain(late.hash);
    fx.narwhal.stop();
  }, 10000);

  // Rounds r to r + n - 1; `inTime(k, id)` says whose certificate of round r + k is here before the next batch. Returns the rounds that waited.
  async function drive(fx, n, outs, inTime = () => false) {
    const { r } = await outsiderLate(fx);
    const waited = [];
    let before = 0;
    for (let k = 0; k < n; k++) {
      for (let i = 0; i < 100 && !ownBatch(fx, r + k); i++) await sleep(20);
      expect(ownBatch(fx, r + k)).toBeTruthy();
      if (waits(fx) > before) waited.push(k);
      before = waits(fx);
      for (const c of await finishRound(fx, r + k, outs)) {
        if (inTime(k, c.author_node_id)) await fx.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(c)));
      }
    }
    fx.narwhal.stop();
    return waited;
  }

  test("two that stay away: the pause of each doubles with each miss", async () => {
    const fx = build();
    second(fx);
    expect(await drive(fx, 33, [OUT, SECOND])).toEqual([0, 1, 10, 11, 30, 31]);
  }, 60000);

  test("a certificate that is there in time takes a miss back", async () => {
    const fx = build();
    expect(await drive(fx, 22, [OUT], (k) => k === 4)).toEqual([0, 10, 20]);
  }, 60000);

  test("one whose batch this node did not sign is not waited for", async () => {
    const fx = build();
    const { r } = await outsiderLate(fx, { signed: false });
    await sleep(50);
    expect(ownBatch(fx, r)).toBeTruthy();
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: one batch and one vote a round, whatever the database answers", () => {
  const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
  afterEach(() => jest.restoreAllMocks());
  const busy = () => { throw new Error("database is locked"); };
  const allOwn = (fx, r) => new Set(fx.published.filter((m) => m.topic === "tip/mempool").map((m) => deserializeBatch(decode("Batch", m.buf)))
    .filter((b) => b.author_node_id === SELF && b.round === r).map((b) => b.hash));

  test("a batch the database refuses is not sent until it is stored, and stays the only one of its round", async () => {
    const fx = build();
    const refuse = jest.spyOn(fx.dag, "setConsensusMeta").mockImplementation(busy);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(500);
    expect(allOwn(fx, r).size).toBe(0);
    expect(fx.narwhal.stats().metrics.writes_refused).toBeGreaterThan(0);
    refuse.mockRestore();
    await sleep(300);
    expect(allOwn(fx, r).size).toBe(1);
    expect(JSON.parse(fx.dag.getConsensusMeta("narwhal_own_batch")).hash).toBe([...allOwn(fx, r)][0]);
    // The round begins again (the certificate could not be stored): the same batch, not one with the new record.
    const save = fx.dag.saveCertificate.bind(fx.dag);
    let once = true;
    jest.spyOn(fx.dag, "saveCertificate").mockImplementation((c) => {
      if (once && c.author_node_id === SELF) { once = false; throw new Error("database connection is busy"); }
      return save(c);
    });
    const sentBefore = fx.published.length;
    expect(fx.mempool.add(testTx(41)).added).toBe(true);
    ackOwn(fx, r, B);
    await sleep(300);
    expect(once).toBe(false);
    expect(fx.published.length).toBeGreaterThan(sentBefore);
    expect(allOwn(fx, r).size).toBe(1);
    fx.narwhal.stop();
  }, 10000);

  test("a round begun again while the database refuses keeps the batch it made", async () => {
    const fx = build();
    const refuse = jest.spyOn(fx.dag, "setConsensusMeta").mockImplementation(busy);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(300);
    expect(fx.narwhal.stats().metrics.writes_refused).toBeGreaterThan(0);
    fx.narwhal.enterSyncMode();
    fx.narwhal.exitSyncMode(r - 1);
    expect(fx.narwhal.currentRound()).toBe(r);
    refuse.mockRestore();
    expect(fx.mempool.add(testTx(43)).added).toBe(true);
    await sleep(900);
    expect(allOwn(fx, r).size).toBe(1);
    expect(JSON.parse(fx.dag.getConsensusMeta("narwhal_own_batch")).hash).toBe([...allOwn(fx, r)][0]);
    fx.narwhal.stop();
  }, 10000);

  test("records of a batch the database refuses stay stored as waiting until it takes the batch", async () => {
    const fx = build({ disk: true });
    const refuse = jest.spyOn(fx.dag, "setConsensusMeta").mockImplementation(busy);
    const tx = testTx(44);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    expect(fx.mempool.add(tx).added).toBe(true);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(300);
    expect(fx.mempool.has(tx.tx_id)).toBe(false);
    expect(fx.dag.getMempoolTx(tx.tx_id)).toBeTruthy();
    refuse.mockRestore();
    await sleep(400);
    expect(JSON.parse(fx.dag.getConsensusMeta("narwhal_own_batch")).txs.map((t) => t.tx_id)).toEqual([tx.tx_id]);
    expect(fx.dag.getMempoolTx(tx.tx_id)).toBeFalsy();
    fx.narwhal.stop();
  }, 10000);

  test("records of a refused batch stay stored as waiting when its round begins again", async () => {
    const fx = build({ disk: true });
    const refuse = jest.spyOn(fx.dag, "setConsensusMeta").mockImplementation(busy);
    const tx = testTx(45);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    expect(fx.mempool.add(tx).added).toBe(true);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(100);
    fx.narwhal.enterSyncMode();
    fx.narwhal.exitSyncMode(r - 1);
    await sleep(100);
    expect(fx.mempool.has(tx.tx_id)).toBe(false);
    expect(fx.dag.getMempoolTx(tx.tx_id)).toBeTruthy();
    refuse.mockRestore();
    await sleep(400);
    expect(JSON.parse(fx.dag.getConsensusMeta("narwhal_own_batch")).txs.map((t) => t.tx_id)).toEqual([tx.tx_id]);
    expect(fx.dag.getMempoolTx(tx.tx_id)).toBeFalsy();
    fx.narwhal.stop();
  }, 10000);

  test("a refused batch tried again later does not take the place of a newer one, and is not sent", async () => {
    const fx = build({ disk: true });
    const store = fx.dag.setConsensusMeta.bind(fx.dag);
    let refused = null;                                    // the round whose batch the database refuses
    const refuse = jest.spyOn(fx.dag, "setConsensusMeta").mockImplementation((k, v, ...rest) => {
      if (k === "narwhal_own_batch" && refused !== 0) { const b = JSON.parse(v); refused = refused || b.round; if (b.round === refused) busy(); }
      return store(k, v, ...rest);
    });
    const tx = testTx(46);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    expect(fx.mempool.add(tx).added).toBe(true);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(50);
    expect(refused).toBe(r);
    const prev = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
    for (const [id, acker] of [[B, C], [C, B]]) await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, id, [id, acker], prev));
    for (let i = 0; i < 100 && JSON.parse(fx.dag.getConsensusMeta("narwhal_own_batch") || "{}").round !== r + 1; i++) await sleep(50);
    refused = 0;                                           // from here on it takes everything
    await sleep(500);
    const kept = JSON.parse(fx.dag.getConsensusMeta("narwhal_own_batch"));
    expect([kept.round, kept.txs.map((t) => t.tx_id)]).toEqual([r + 1, [tx.tx_id]]);
    expect([allOwn(fx, r).size, allOwn(fx, r + 1).size]).toEqual([0, 1]);
    refuse.mockRestore();
    fx.narwhal.stop();
  }, 15000);

  test("a batch that a newer one replaced is not sent again either, and its records stay stored until the newer one is", async () => {
    const fx = build({ disk: true });
    const refuse = jest.spyOn(fx.dag, "setConsensusMeta").mockImplementation(busy);
    const tx = testTx(50);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    expect(fx.mempool.add(tx).added).toBe(true);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(CONSENSUS.ROUND_TIMEOUT_MS + 500);          // asked to send it again meanwhile
    const prev = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
    for (const [id, acker] of [[B, C], [C, B]]) await fx.narwhal.handleIncomingCertificate(peerCert(fx, r, id, [id, acker], prev));
    for (let i = 0; i < 100 && fx.mempool.has(tx.tx_id) === false && fx.narwhal.currentRound() === r; i++) await sleep(50);
    await sleep(CONSENSUS.BATCH_WAIT_MS + 700);
    expect(fx.mempool.has(tx.tx_id)).toBe(false);           // in the batch of r + 1, not stored either
    expect(fx.dag.getMempoolTx(tx.tx_id)).toBeTruthy();
    refuse.mockRestore();
    await sleep(500);
    expect(JSON.parse(fx.dag.getConsensusMeta("narwhal_own_batch")).round).toBe(r + 1);
    expect(fx.dag.getMempoolTx(tx.tx_id)).toBeFalsy();
    expect([allOwn(fx, r).size, allOwn(fx, r + 1).size]).toEqual([0, 1]);
    fx.narwhal.stop();
  }, 15000);

  test("a record accepted after an earlier refusal, whatever its reason, still waits after a restart", async () => {
    const fx = build({ disk: true });
    for (const [i, reason] of [[47, "mempool_full"], [48, "mempool_ttl_expired"], [49, "revalidation_failed"]]) {
      fx.dag.saveTxRejection({ tx_id: testTx(i).tx_id, reason, dropper_node_id: SELF, tx_type: "REGISTER_CONTENT", tx_data: testTx(i) });
      expect(fx.mempool.add(testTx(i)).added).toBe(true);
    }
    fx.narwhal.enterSyncMode();
    fx.narwhal.start();
    expect([47, 48, 49].map((i) => fx.mempool.has(testTx(i).tx_id))).toEqual([true, true, true]);
    fx.narwhal.stop();
  });

  test("so does one whose id was refused after it was accepted here: that says nothing about the copy that waits", async () => {
    const fx = build({ disk: true });
    expect(fx.mempool.add(testTx(50)).added).toBe(true);
    fx.dag.saveTxRejection({ tx_id: testTx(50).tx_id, reason: "revalidation_failed", dropper_node_id: SELF, tx_type: "REGISTER_CONTENT", tx_data: testTx(50) });
    fx.narwhal.enterSyncMode();
    fx.narwhal.start();
    expect(fx.mempool.has(testTx(50).tx_id)).toBe(true);
    fx.narwhal.stop();
  });

  test("a vote the database refuses is sent once it is stored, and another batch of that author and round is not signed", async () => {
    const fx = build();
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    const parents = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
    const refuse = jest.spyOn(fx.dag, "recordSeenVote").mockImplementation(busy);
    const acks = () => fx.published.filter((m) => m.topic === "tip/consensus").length;
    const none = acks();
    const batches = [[], [testTx(42)]].map((txs) => createBatch(r, B, txs, fx.kp[B].privateKey, parents));
    for (const b of batches) fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(b)));
    // A later vote the database would take waits its turn as well.
    refuse.mockImplementationOnce(busy);
    await sleep(300);
    expect(acks() - none).toBe(0);
    expect(fx.narwhal.stats().metrics.equivocation_refused).toBe(1);
    refuse.mockRestore();
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r, C, [], fx.kp[C].privateKey, parents))));
    expect(acks() - none).toBe(0);
    await sleep(300);
    expect(acks() - none).toBe(2);
    expect(fx.dag.getSeenVote(r, B).batch_hash).toBe(batches[0].hash);
    fx.narwhal.stop();
  }, 10000);

  test("its batch and its votes leave only once they are stored", async () => {
    const fx = build();
    const held = [];
    fx.dag.whenStored = (fn) => { held.push(fn); };
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);
    const r = fx.narwhal.currentRound();
    await deliverPreviousRound(fx, r);
    await sleep(20);
    const parents = fx.dag.getCertificatesByRound(r - 1).map((c) => c.hash);
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(r, B, [], fx.kp[B].privateKey, parents))));
    await sleep(20);
    const out = () => fx.published.map((m) => m.topic).filter((t) => t !== "tip/certificates").sort();
    expect(out()).toEqual([]);
    held.splice(0).forEach((fn) => fn());
    expect(new Set(out())).toEqual(new Set(["tip/consensus", "tip/mempool"]));
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: a parent gossip has not brought is asked of the node that names it", () => {
  // Round 1 is here; `late` (round 2, by the node outside the committee) is not. B names it in its round-3 batch.
  async function heldBatch({ fetchCertificates, author = B, deep = false, nodeCount } = {}) {
    const fx = build({ nodeCount, fetchCertificates: (...a) => fetchCertificates(fx, ...a) });
    const below = seedRound(fx, 1);
    fx.below = below;
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(1);
    await sleep(20);
    const here = [[B, C], [C, B]].map(([id, other]) => makeCert(fx, 2, id, [id, other], below));
    for (const c of here) await fx.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(c)));
    fx.first = makeCert(fx, 1, OUT, [B, C], []);
    fx.late = makeCert(fx, 2, OUT, [B, C], deep ? [...below, fx.first.hash] : below);
    const batch = createBatch(3, author, [], fx.kp[author].privateKey, [...here, fx.late].map((c) => c.hash));
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(batch)));
    fx.signed = () => !!fx.dag.getSeenVote(3, author);
    fx.fetches = () => fx.narwhal.stats().metrics.parent_fetches;
    return fx;
  }
  const wire = (c) => encode("Certificate", serializeCertificate(c));

  test("not at once, then exactly the missing one, from that node, and the batch is signed", async () => {
    const asked = [];
    const fx = await heldBatch({ fetchCertificates: async (f, from, hashes, round) => { asked.push([from, hashes, round]); return [wire(f.late)]; } });
    await sleep(100);
    expect(asked).toEqual([]);
    await sleep(400);
    expect(asked).toEqual([[B, [fx.late.hash], 2]]);
    expect(fx.signed()).toBe(true);
    await sleep(500);
    expect(asked).toHaveLength(1);
    fx.narwhal.stop();
  }, 10000);

  test("one that came by then is not asked for", async () => {
    const fx = await heldBatch({ fetchCertificates: async () => { throw new Error("not needed"); } });
    await fx.narwhal.handleIncomingCertificate(wire(fx.late));
    await sleep(500);
    expect([fx.signed(), fx.fetches()]).toEqual([true, 0]);
    fx.narwhal.stop();
  }, 10000);

  test("a parent that waits for its own parent: that one is asked for next", async () => {
    const asked = [];
    const fx = await heldBatch({ deep: true, fetchCertificates: async (f, _from, hashes) => { asked.push(...hashes); return [f.late, f.first].filter((c) => hashes.includes(c.hash)).map(wire); } });
    await sleep(900);
    expect(asked).toEqual([fx.late.hash, fx.first.hash]);
    expect(fx.signed()).toBe(true);
    fx.narwhal.stop();
  }, 10000);

  test("a node that never sends it is asked a few times and no more; a certificate that is not valid is not taken, and checked once an answer", async () => {
    const out = ["log", "warn", "error"].map((k) => jest.spyOn(console, k).mockImplementation(() => {}));
    const fx = await heldBatch({ fetchCertificates: async (f, _from, hashes) => {
      if (f.fetches() % 2) throw new Error("no answer");
      return [Buffer.from("not a certificate"), ...Array(4).fill(wire({ ...f.late, signature: "00" }))];
    } });
    await sleep(2500);
    expect(fx.fetches()).toBe(5);
    expect([fx.signed(), !!fx.dag.getCertificate(fx.late.hash)]).toEqual([false, false]);
    expect(out.flatMap((o) => o.mock.calls).filter((c) => c.join(" ").includes("Rejected certificate from"))).toHaveLength(2);
    out.forEach((o) => o.mockRestore());
    fx.narwhal.stop();
  }, 10000);

  test("one certificate of an answer that cannot be stored does not cost the rest", async () => {
    const id = "tip://node/more";
    let other;
    const fx = await heldBatch({ nodeCount: 5, fetchCertificates: async (f, _from, hashes) => [f.late, other].filter((c) => hashes.includes(c.hash)).map(wire) });
    fx.kp[id] = generateMLDSAKeypair();
    fx.dag.saveNode({ node_id: id, name: id, public_key: fx.kp[id].publicKey, status: "active", registered_at: 1767225600000 });
    other = makeCert(fx, 2, id, [B, C], fx.below);
    const parents = [...fx.dag.getCertificatesByRound(2).map((c) => c.hash), fx.late.hash, other.hash];
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(3, C, [], fx.kp[C].privateKey, parents))));
    const save = fx.dag.saveCertificate;
    let failed = 0;
    fx.dag.saveCertificate = (c) => { if (c.hash === fx.late.hash) { failed++; throw new Error("database is locked"); } return save(c); };
    await sleep(700);
    expect(failed).toBeGreaterThan(0);
    expect(!!fx.dag.getCertificate(other.hash)).toBe(true);
    fx.narwhal.stop();
  }, 10000);

  test("an answer is taken one certificate at a time, and only what was asked for", async () => {
    let extra; let ticks = 0; let running = true;
    const fx = await heldBatch({ fetchCertificates: async (f) => {
      extra = Array.from({ length: 5 }, (_, i) => makeCert(f, 1, OUT, i % 2 ? [B, C] : [C, B], []));
      (function tick() { if (running && !f.dag.getCertificate(f.late.hash)) { ticks++; setImmediate(tick); } })();
      return [...extra, f.first, f.late, f.late].map(wire);
    } });
    for (let i = 0; i < 40 && !fx.signed(); i++) await sleep(50);
    running = false;
    expect(fx.signed()).toBe(true);
    expect([...extra, fx.first].filter((c) => fx.dag.getCertificate(c.hash))).toEqual([]);
    expect(ticks).toBeGreaterThanOrEqual(6);        // other work ran between the certificates
    fx.narwhal.stop();
  }, 10000);

  test("one request a node at a time, and nodes outside the committee share four places", async () => {
    const open = [];
    const fx = await heldBatch({ author: OUT, fetchCertificates: (_f, from) => { open.push(from); return new Promise(() => {}); } });
    const parents = [...fx.dag.getCertificatesByRound(2).map((c) => c.hash), fx.late.hash];
    const more = Array.from({ length: 6 }, (_, i) => `tip://node/more${i}`);
    for (const id of more) {
      const kp = generateMLDSAKeypair();
      fx.dag.saveNode({ node_id: id, name: id, public_key: kp.publicKey, status: "active", registered_at: 1767225600000 });
      fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(3, id, [], kp.privateKey, parents))));
    }
    fx.narwhal.handleIncomingBatch(encode("Batch", serializeBatch(createBatch(3, C, [], fx.kp[C].privateKey, parents))));
    await sleep(1000);
    expect(open.filter((id) => id !== C)).toEqual([OUT, ...more.slice(0, 3)]);
    expect(open.filter((id) => id === C)).toHaveLength(1);
    fx.narwhal.stop();
  }, 10000);
});

describe("narwhal: a certificate takes a record off this node's waiting list", () => {
  const carry = async (fx, tx) => {
    const below = seedRound(fx, 1);
    fx.narwhal.start();
    fx.narwhal.exitSyncMode(999);
    await sleep(50);                                // its own batch is made: the record waits for the next one
    expect(fx.mempool.add(signed).added).toBe(true);
    const batch = createBatch(2, B, [tx], fx.kp[B].privateKey, below);
    const cert = createCertificate(2, B, batch, [B, C].map((id) => createBatchAck(batch.hash, id, nowMs(), fx.kp[id].privateKey)), below, fx.kp[B].privateKey);
    await fx.narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(cert)));
    expect(fx.dag.getCertificate(cert.hash)).toBeTruthy();
    const waiting = fx.mempool.has(tx.tx_id);
    fx.narwhal.stop();
    return waiting;
  };
  const signed = { ...testTx(51), signature: "ab" };

  test.each([["the record itself", (t) => t, false], ["a copy with another signature", (t) => ({ ...t, signature: "cd" }), true],
    ["a copy with other content", (t) => ({ ...t, data: { ...t.data, other: 1 } }), true]])("from the activation: %s", async (_n, make, stays) => {
    const fx = build();
    expect(await carry(fx, make(signed))).toBe(stays);
  });

  test("before it the id alone decides, as it did", async () => {
    const fx = build({ activationMs: LEGACY });
    expect(await carry(fx, { ...signed, signature: "cd" })).toBe(false);
  });
});
