/**
 * @file tests/helpers/partial-mesh-harness.js
 * @description Shared harness for partial-mesh consensus simulations: real
 * Narwhal + Bullshark nodes over an in-memory bus that models direct links,
 * gossip forwarding and the receiver's acceptance rule ("author" = 2.9.20,
 * "neighbor" = 2.9.21). Require AFTER PC.init(); call init() in beforeAll.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, shake256, computeTxId } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const participants = require(path.join(SRC, "consensus", "participants"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));


const T0 = 1767225600000;
const getNodeKey = (dag, nodeId) => (dag.getNode(nodeId)?.public_key || null);
const ACK = "/tip/consensus-ack/1.0.0";

// ── topology-aware bus ─────────────────────────────────────────────────────
function createTopologyNet({ links, rule }) {
  const linkSet = new Set();
  for (const [a, b] of links) { linkSet.add(`${a}|${b}`); linkSet.add(`${b}|${a}`); }
  const down = new Set();   // nodes taken off the network (crash, power cut)
  const linked = (a, b) => !down.has(a) && !down.has(b) && linkSet.has(`${a}|${b}`);
  const topicHandlers = new Map();
  const protoHandlers = new Map();
  const ruleOf = typeof rule === "function" ? rule : () => rule;
  const stats = { relayed: { mempool: 0, consensus: 0, certificates: 0 }, dropped: 0, delivered: 0 };

  // Nodes reachable from `src` through links (gossip forwarding).
  function reachable(src) {
    const seen = new Set([src]); const q = [src];
    while (q.length) {
      const x = q.shift();
      for (const y of topicHandlers.keys()) if (!seen.has(y) && linked(x, y)) { seen.add(y); q.push(y); }
    }
    seen.delete(src);
    return seen;
  }

  function adapterFor(nodeId) {
    if (!protoHandlers.has(nodeId)) protoHandlers.set(nodeId, {});
    const TOPICS = { MEMPOOL: "mempool", CONSENSUS: "consensus", CERTIFICATES: "certificates" };
    const conn = () => ({ remotePeer: { toString: () => nodeId } });
    const fakeStream = (buf) => ({ source: (async function* () { yield buf; })(), sink: async () => { }, close() { } });

    function publish(topic, buf) {
      for (const to of reachable(nodeId)) {
        const direct = linked(nodeId, to);
        const accept = direct || ruleOf(to) === "neighbor";
        if (!accept) { stats.dropped++; continue; }
        if (!direct) { stats.relayed[topic]++; }
        stats.delivered++;
        const fn = topicHandlers.get(to)?.[topic];
        if (fn) setImmediate(() => { try { fn(buf); } catch (_e) { /* ignore */ } });
      }
      return Promise.resolve();
    }
    function sendAckDirect(buf, toNodeId) {
      if (!linked(nodeId, toNodeId)) return Promise.resolve(false);
      const handler = protoHandlers.get(toNodeId)?.[ACK];
      if (!handler) return Promise.resolve(false);
      setImmediate(() => { try { handler({ stream: fakeStream(buf), connection: conn() }); } catch (_e) { /* ignore */ } });
      return Promise.resolve(true);
    }
    function broadcastToAuthorized(buf, protocol) {
      for (const [to, ph] of protoHandlers) {
        if (to === nodeId || !linked(nodeId, to)) continue;
        const handler = ph[protocol];
        if (handler) setImmediate(() => { try { handler({ stream: fakeStream(buf), connection: conn() }); } catch (_e) { /* ignore */ } });
      }
      return Promise.resolve();
    }
    function handle(protocol, handler) { protoHandlers.get(nodeId)[protocol] = handler; return Promise.resolve(); }
    return {
      TOPICS, CONSENSUS_ACK_PROTOCOL: ACK, CONSENSUS_ACK_REQUEST_PROTOCOL: "/tip/consensus-ack-request/1.0.0",
      ROTATION_COORD_PROTOCOL: "/tip/rotation-coord/1.0.0",
      publish, sendAckDirect, broadcastToAuthorized, handle,
      sendAckRequest: () => Promise.resolve(null), onPeerAuthorized: () => { },
    };
  }
  return { adapterFor, setTopicHandlers: (id, h) => topicHandlers.set(id, h), stats, linked, down: (id) => down.add(id) };
}

/** @param {number} [firstCommitRound]  hold every commit until this round: what a slow machine does by chance */
function makeNode(nodeId, kp, registered, committeeIds, net, { firstCommitRound = 0 } = {}) {
  const dag = initDAG({ dbPath: ":memory:" });
  for (const m of registered) dag.saveNode({ node_id: m.nodeId, name: m.nodeId, public_key: m.publicKey, status: "active", registered_at: T0 });
  const config = { nodeId, nodeRegisteredId: nodeId, nodePrivateKey: kp.privateKey, nodePublicKey: kp.publicKey };
  const scoring = initScoring(dag, config);
  const mempool = createMempool(dag, { nodeId });
  const commitHandler = createCommitHandler({ dag, scoring, config, nodeId });
  const committee = [...committeeIds].sort();
  const getCommittee = () => committee;
  const network = net.adapterFor(nodeId);
  const orderedTxIds = [];
  const bullshark = createBullshark({
    dag, getNodeIds: getCommittee, onMissingCertsTimeout: () => { },
    onOrderedTxs: (orderedTxs, round, certTimestamp) => {
      for (const t of orderedTxs) orderedTxIds.push(t.tx_id);
      return commitHandler.commitOrderedTxs(orderedTxs, round, { certTimestamp });
    },
    proposer: { nodeId, nodePrivateKey: kp.privateKey, nodePublicKey: kp.publicKey, submitTx: (tx) => mempool.add(tx), coordinator: null },
  });
  const narwhal = createNarwhal({
    dag, mempool, network, config,
    getNodeKey: (nId) => getNodeKey(dag, nId),
    getNodeCount: () => participants.getNodeCount(dag),
    getCommittee,
    onCommit: (certificates, round) => (round < firstCommitRound ? undefined : bullshark.onRoundComplete(certificates, round)),
    onCertSaved: (cert) => { if (typeof bullshark.onCertSaved === "function") bullshark.onCertSaved(cert.hash); },
    isPeerDivergent: () => false, peerJoinState: () => "ready", divergentPeers: () => [],
  });
  network.handle(ACK, async ({ stream }) => {
    const chunks = [];
    for await (const c of stream.source) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    narwhal.handleIncomingAck(Buffer.concat(chunks));
  });
  net.setTopicHandlers(nodeId, {
    mempool: (buf) => narwhal.handleIncomingBatch(buf),
    consensus: (buf) => narwhal.handleIncomingAck(buf),
    certificates: (buf) => narwhal.handleIncomingCertificate(buf),
  });
  return { nodeId, dag, mempool, narwhal, bullshark, orderedTxIds, sealed: () => narwhal.stats().metrics.own_certs_sealed };
}

function waitFor(predicate, { timeoutMs = 30000, intervalMs = 100 } = {}) {
  return new Promise((resolve, reject) => {
    const start = nowMs();
    const tick = () => {
      let ok = false; try { ok = predicate(); } catch (_e) { ok = false; }
      if (ok) return resolve(true);
      if (nowMs() - start > timeoutMs) return reject(new Error("waitFor: timed out"));
      setTimeout(tick, intervalMs);
    };
    tick();
  });
}


/**
 * Every node ordered all of `ids`, in one and the same order.
 *
 * A record whose certificate waits 30 rounds for a commit is sent again by its own node. When the
 * first commit comes that late it is ordered a second time, and the commit handler applies it once.
 * Such a second copy is accepted only when a node reports that it sent the record again. Nodes may
 * be a commit apart when we look, so a shorter list must be the beginning of the longest one.
 */
function expectOneOrder(nodes, ids) {
  const wanted = new Set(ids);
  const all = Object.values(nodes);
  const lists = all.map((n) => n.orderedTxIds.filter((t) => wanted.has(t)));
  const longest = lists.reduce((a, b) => (b.length > a.length ? b : a));
  for (const list of lists) {
    expect(new Set(list).size).toBe(wanted.size);
    expect(list).toEqual(longest.slice(0, list.length));
  }
  const sentAgain = all.map((n) => n.narwhal.stats().metrics)
    .reduce((sum, m) => sum + m.sealed_txs_requeued + m.sealed_unreachable_txs_requeued, 0);
  expect(longest.length).toBeLessThanOrEqual(wanted.size + sentAgain);
  return sentAgain;
}

async function init() { await initCrypto(); await loadTypes(); }

module.exports = { init, createTopologyNet, makeNode, waitFor, expectOneOrder, generateMLDSAKeypair, shake256, computeTxId, nowMs };
