/**
 * @file tests/helpers/cluster.js
 * @description Deterministic in-process N-node consensus cluster.
 *
 * Wires N copies of the REAL Narwhal+Bullshark+commit-handler over a controllable
 * in-memory bus, driven by a VIRTUAL CLOCK (jest fake timers) instead of the wall
 * clock. Rounds advance explicitly via `tickRound()`, so timing-dependent bugs
 * are reproducible and the whole simulation runs in milliseconds, not seconds.
 *
 *   const cluster = createInProcessCluster({ nodeCount: 3 });
 *   const id = cluster.nodes[0].submitTx(buildTx());
 *   cluster.setDelay(0, 1, 2);          // delay node0 -> node1 by 2 ticks
 *   await cluster.tickRounds(10);
 *   // invariant: every submitted tx is on every DAG OR explicitly rejected
 *   assert(cluster.nodes.every(n => n.dag.getTx(id)) || cluster.commitHandlerRejections.has(id));
 *
 * Only the network is faked; narwhal/bullshark/commit-handler are the real code.
 *
 * Usage contract: the test enables fake timers before creating the cluster:
 *   beforeAll(async () => { await initCrypto(); await loadTypes(); });
 *   beforeEach(() => jest.useFakeTimers({ doNotFake: ["setImmediate", "queueMicrotask", "nextTick"] }));
 *   afterEach(() => jest.useRealTimers());
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { generateMLDSAKeypair, shake256, computeTxId } = require(path.join(SHARED, "crypto"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const participants = require(path.join(SRC, "consensus", "participants"));

// The modules one node runs. A mixed-version test passes another tree's set for some nodes.
const THIS_TREE = { initDAG, initScoring, createMempool, createNarwhal, createBullshark, createCommitHandler, participants };

/** The same module set loaded from another checkout (its node/src and shared). */
function loadTree(repoRoot) {
  const src = path.join(repoRoot, "node", "src");
  // That tree's own protocol constants, initialised from its genesis as a node does at boot.
  const PC = require(path.join(repoRoot, "shared", "protocol-constants"));
  try { PC.init(require(path.join(src, "genesis")).getGenesisPayload().protocol_constants); } catch (_e) { /* already */ }
  return {
    initDAG: require(path.join(src, "dag")).initDAG,
    initScoring: require(path.join(src, "scoring")).initScoring,
    createMempool: require(path.join(src, "consensus", "mempool")).createMempool,
    createNarwhal: require(path.join(src, "consensus", "narwhal")).createNarwhal,
    createBullshark: require(path.join(src, "consensus", "bullshark")).createBullshark,
    createCommitHandler: require(path.join(src, "consensus", "commit-handler")).createCommitHandler,
    participants: require(path.join(src, "consensus", "participants")),
    repoRoot,
  };
}

let _dbSeq = 0;   // unique SQLite file names within a run
const T0 = require("../../../shared/protocol-constants").CONSENSUS.BFT_TIME_GENESIS_MS + 1000; // just past the genesis floor
const getNodeKey = (dag, nodeId) => (dag.getNode(nodeId)?.public_key || null);

// Flush the real microtask + setImmediate queue (fake timers leave these real).
const flush = () => new Promise((r) => setImmediate(r));

const ACK = "/tip/consensus-ack/1.0.0";

// ── controllable, queued bus ──────────────────────────────────────────────────
//
// Messages are ENQUEUED, not delivered immediately, and drained per tick in a
// deterministic order. setDelay(from, to, ticks) holds a sender->receiver edge's
// messages for N ticks, the hook for reproducing message-ordering bugs.

function createBus() {
  const topicHandlers = new Map(); // nodeId -> { [topic]: (buf) => void }
  const protoHandlers = new Map(); // nodeId -> { [protocol]: ({stream,connection}) => void }
  const delays = new Map();        // "from->to" -> ticks
  const topicDelays = new Map();   // "from->to:topic" -> extra ticks for one gossip topic
  const partitioned = new Set();   // node ids cut off from the bus
  const certBufs = [];             // every CERTIFICATES buf ever published (for cert-tail replay)
  const queue = [];
  let tick = 0;
  let jitter = null;               // (from, to) => extra ticks for one message
  const transforms = new Map();    // nodeId -> (topic, buf, toId) => buf | null (null drops it)
  const certServers = new Map();   // nodeId -> (hashes) => encoded certificates it holds
  const taps = new Map();          // nodeId -> (channel, buf, fromId) => void, sees every message it receives

  const fakeStream = (buf) => ({
    source: (async function* () { yield buf; })(),
    sink: async (it) => { for await (const _c of it) { /* drain */ } },
    close() { /* noop */ },
  });
  const delayFor = (from, to) => delays.get(`${from}->${to}`) || 0;
  const edgeCount = new Map();     // "tick|from|to" -> messages so far (a message's identity for jitter)
  const enqueue = (from, to, run, extra = 0) => {
    if (partitioned.has(from) || partitioned.has(to)) return; // dropped: node is offline
    let j = 0;
    if (jitter) {
      const k = `${tick}|${from}|${to}`;
      const n = edgeCount.get(k) || 0;
      edgeCount.set(k, n + 1);
      if (edgeCount.size > 50000) edgeCount.clear();
      j = jitter(from, to, tick, n);
    }
    queue.push({ to, dueTick: tick + delayFor(from, to) + extra + j, run });
  };

  function adapterFor(nodeId) {
    if (!protoHandlers.has(nodeId)) protoHandlers.set(nodeId, {});
    const TOPICS = { MEMPOOL: "mempool", CONSENSUS: "consensus", CERTIFICATES: "certificates" };
    const conn = () => ({ remotePeer: { toString: () => nodeId } });
    const toStream = (toId, protocol, buf) => enqueue(nodeId, toId, () => {
      const t = taps.get(toId);
      if (t) t(protocol, buf, nodeId);
      const h = protoHandlers.get(toId)?.[protocol];
      if (h) return h({ stream: fakeStream(buf), connection: conn() });
    });

    return {
      TOPICS,
      CONSENSUS_ACK_PROTOCOL: ACK,
      CONSENSUS_ACK_REQUEST_PROTOCOL: "/tip/consensus-ack-request/1.0.0",
      ROTATION_COORD_PROTOCOL: "/tip/rotation-coord/1.0.0",
      publish(topic, buf0) {
        const tf = transforms.get(nodeId);
        for (const [otherId, h] of topicHandlers) {
          if (otherId === nodeId) continue;
          const fn = h[topic];
          const buf = tf ? tf(topic, buf0, otherId) : buf0;
          if (!buf) continue;
          if (topic === TOPICS.CERTIFICATES && !certBufs.includes(buf)) certBufs.push(buf); // captured for cert-tail replay
          if (fn) enqueue(nodeId, otherId, () => { const t = taps.get(otherId); if (t) t(topic, buf, nodeId); return fn(buf); }, topicDelays.get(`${nodeId}->${otherId}:${topic}`) || 0);
        }
        if (topic === TOPICS.CERTIFICATES && !tf && !certBufs.includes(buf0)) certBufs.push(buf0);
        return Promise.resolve();
      },
      sendAckDirect(buf, toNodeId) {
        if (!protoHandlers.get(toNodeId)?.[ACK]) return Promise.resolve(false);
        toStream(toNodeId, ACK, buf);
        return Promise.resolve(true);
      },
      broadcastToAuthorized(buf, protocol) {
        for (const [otherId] of protoHandlers) {
          if (otherId === nodeId) continue;
          toStream(otherId, protocol, buf);
        }
        return Promise.resolve();
      },
      handle(protocol, handler) { protoHandlers.get(nodeId)[protocol] = handler; return Promise.resolve(); },
      sendAckRequest: () => Promise.resolve(null),
      onPeerAuthorized: () => { },
    };
  }

  async function drain() {
    let guard = 0;
    while (guard++ < 10000) {
      const due = queue.filter((m) => m.dueTick <= tick);
      if (due.length === 0) break;
      for (const m of due) queue.splice(queue.indexOf(m), 1);
      // Deliver this pass's messages in FIFO order; `await` flushes each
      // handler's microtasks. One setImmediate flush per pass settles any
      // macrotask work before re-checking for cascaded messages.
      for (const m of due) { try { await m.run(); } catch (_e) { /* ignore */ } }
      await flush();
    }
  }

  return {
    adapterFor,
    setTopicHandlers: (nodeId, h) => topicHandlers.set(nodeId, h),
    setDelay: (from, to, ticks) => delays.set(`${from}->${to}`, ticks),
    setTopicDelay: (from, to, topic, ticks) => topicDelays.set(`${from}->${to}:${topic}`, ticks),
    partition: (nodeId) => partitioned.add(nodeId),
    heal: (nodeId) => partitioned.delete(nodeId),
    setJitter: (fn) => { jitter = fn; },
    isPartitioned: (nodeId) => partitioned.has(nodeId),
    setTransform: (nodeId, fn) => { if (fn) transforms.set(nodeId, fn); else transforms.delete(nodeId); },
    setTap: (nodeId, fn) => { if (fn) taps.set(nodeId, fn); else taps.delete(nodeId); },
    // A message from one node to one other on a gossip topic, past the
    // sender's transform (an adversary sending different things to different nodes).
    inject(fromId, toId, topic, buf) {
      if (topic === "certificates" && !certBufs.includes(buf)) certBufs.push(buf);
      enqueue(fromId, toId, () => {
        const fn = topicHandlers.get(toId)?.[topic];
        if (!fn) return undefined;
        const t = taps.get(toId);
        if (t) t(topic, buf, fromId);
        return fn(buf);
      });
    },
    setCertServer: (nodeId, fn) => certServers.set(nodeId, fn),
    // Certificates asked for by hash (sync-handler's fetchCertificates): a request, an answer, 5 s at most.
    fetchCertificates: (selfId, fromId, hashes) => new Promise((resolve) => {
      const late = setTimeout(() => resolve([]), 5000);
      if (late && typeof late.unref === "function") late.unref();
      enqueue(selfId, fromId, () => {
        const serve = certServers.get(fromId);
        const bufs = serve ? serve(hashes) : [];
        enqueue(fromId, selfId, () => { clearTimeout(late); resolve(bufs); });
      });
    }),
    certBufs,
    advanceTick: () => { tick += 1; },
    drain,
  };
}

// ── certificate index for the in-memory store ─────────────────────────────────
//
// The in-memory store scans every certificate on each by-round lookup; over a
// few hundred rounds the scans dominate a simulation. This keeps a by-round
// index beside it (same results, same order) for the lookups consensus uses.
function indexCertificates(dag) {
  const byRound = new Map();        // round -> Map(hash -> cert)
  const add = (c) => {
    if (!c || !c.hash) return;
    if (!byRound.has(c.round)) byRound.set(c.round, new Map());
    byRound.get(c.round).set(c.hash, c);
  };
  const orig = {
    saveCertificate: dag.saveCertificate, pruneCertificatesBefore: dag.pruneCertificatesBefore,
  };
  const cmp = (a, b) => (a.author_node_id < b.author_node_id ? -1 : a.author_node_id > b.author_node_id ? 1 : 0);
  dag.saveCertificate = (cert) => { const r = orig.saveCertificate(cert); add(dag.getCertificate(cert.hash)); return r; };
  dag.getCertificatesByRound = (round) => [...(byRound.get(round) || new Map()).values()].sort(cmp);
  dag.getCertificateByAuthorRound = (author, round) => {
    for (const c of (byRound.get(round) || new Map()).values()) if (c.author_node_id === author) return c;
    return null;
  };
  dag.getLatestRound = () => { let m = 0; for (const [r, s] of byRound) if (s.size > 0 && r > m) m = r; return m; };
  dag.getEarliestCertRound = () => { let m = 0; for (const [r, s] of byRound) if (s.size > 0 && (m === 0 || r < m)) m = r; return m; };
  dag.iterateCertsByRoundRange = function* (from, to) {
    const rounds = [...byRound.keys()].filter(r => r >= from && r <= to).sort((x, y) => x - y);
    for (const r of rounds) for (const c of dag.getCertificatesByRound(r)) yield c;
  };
  dag.getCertificatesFromRound = (from) => [...dag.iterateCertsByRoundRange(from, Number.MAX_SAFE_INTEGER)];
  dag.pruneCertificatesBefore = (cutoff) => {
    const n = orig.pruneCertificatesBefore(cutoff);
    for (const r of [...byRound.keys()]) if (r < cutoff) byRound.delete(r);
    return n;
  };
  for (const h of dag.getAllCertificateHashes()) add(dag.getCertificate(h));
  return dag;
}

// ── node factory (real narwhal+bullshark+commit-handler) ──────────────────────
//
// opts.dag          reuse a DAG (a restart: same database, fresh processes)
// opts.dbPath       a SQLite file instead of the in-memory store
// opts.committee    "static" (the fixed list) or "rotation" (participants over
//                   committee_history, so committed rotations take effect)
// opts.activationMs passed to trees that take the activation as a config value

function makeNode(nodeId, kp, registered, committeeIds, bus, rejections, mods = THIS_TREE, opts = {}) {
  const { initDAG, initScoring, createMempool, createNarwhal, createBullshark, createCommitHandler, participants } = mods;
  let dag = opts.dag;
  if (!dag) {
    dag = opts.dbPath ? initDAG({ dbPath: opts.dbPath }) : indexCertificates(initDAG({ dbPath: ":memory:" }));
  }
  if (!opts.dag && !opts.installed) {
    for (const m of registered) {
      dag.saveNode({ node_id: m.nodeId, name: m.nodeId, public_key: m.publicKey, status: "active", registered_at: T0 });
    }
    if (opts.committee === "rotation") {
      // Rotation 0 is this cluster's committee, not the genesis file's.
      dag.saveCommitteeRotation({
        rotation_number: 0, effective_round: 0, prev_rotation: null,
        committee: registered.filter(m => committeeIds.includes(m.nodeId)).map(m => ({ node_id: m.nodeId, public_key: m.publicKey })),
        signer_node_ids: [], signatures: [], payload_hash: null, committed_at: T0,
      });
    }
  }
  const config = {
    nodeId, nodeRegisteredId: nodeId,
    nodePrivateKey: kp.privateKey, nodePublicKey: kp.publicKey,
    deterministicCommitActivationMs: opts.activationMs,
  };
  const scoring = initScoring(dag, config);
  const mempool = createMempool(dag, { nodeId });
  const commitHandler = createCommitHandler({ dag, scoring, config, mempool, nodeId });
  const committee = [...committeeIds].sort();
  let narwhal = null;
  const getCommittee = opts.committee === "rotation"
    ? (r) => participants.getActiveCommittee(dag, r != null ? r : (narwhal ? narwhal.currentRound() : 1))
    : () => committee;
  const network = bus.adapterFor(nodeId);
  // Each anchor commit's ordered txs, in commit order: the consensus output to compare across nodes.
  const committedGroups = opts.committedGroups || [];

  const bullshark = createBullshark({
    dag,
    getNodeIds: getCommittee,
    deterministicCommitActivationMs: opts.activationMs,
    onMissingCertsTimeout: () => { },
    onOrderedTxs: (orderedTxs, round, certTimestamp, opts = {}) => {
      committedGroups.push({ round, certTimestamp, txIds: orderedTxs.map((t) => t.tx_id) });
      const res = commitHandler.commitOrderedTxs(orderedTxs, round, { certTimestamp, voidRotations: opts.voidRotations, recordsTime: opts.recordsTime });
      // No-loss bookkeeping: an ordered tx that did NOT persist was explicitly
      // rejected by commit-handler (recorded, not silently lost).
      for (const t of orderedTxs) if (!dag.getTx(t.tx_id)) rejections.add(t.tx_id);
      return res;
    },
    proposer: {
      nodeId, nodePrivateKey: kp.privateKey, nodePublicKey: kp.publicKey,
      submitTx: (tx) => mempool.add(tx), coordinator: null,
    },
  });

  narwhal = createNarwhal({
    dag, mempool, network, config,
    getNodeKey: (nId) => getNodeKey(dag, nId),
    getNodeCount: () => participants.getNodeCount(dag),
    getCommittee,
    onCommit: (certs, round) => bullshark.onRoundComplete(certs, round),
    onCertSaved: (cert) => { if (typeof bullshark.onCertSaved === "function") bullshark.onCertSaved(cert.hash); },
    fetchCertificates: (fromId, hashes) => bus.fetchCertificates(nodeId, fromId, hashes),
    isPeerDivergent: () => false,
    peerJoinState: () => "ready",
    divergentPeers: () => [],
  });

  bus.setCertServer(nodeId, (hashes) => hashes.map((h) => dag.getCertificate(h)).filter(Boolean)
    .map((c) => require("../../src/network/proto").encode("Certificate", require("../../src/consensus/certificate-codec").serializeCertificate(c))));
  network.handle(ACK, async ({ stream }) => {
    const chunks = [];
    for await (const chunk of stream.source) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    narwhal.handleIncomingAck(Buffer.concat(chunks));
    try { stream.close(); } catch (_e) { /* ignore */ }
  });
  bus.setTopicHandlers(nodeId, {
    [network.TOPICS.MEMPOOL]: (buf) => narwhal.handleIncomingBatch(buf),
    [network.TOPICS.CONSENSUS]: (buf) => narwhal.handleIncomingAck(buf),
    [network.TOPICS.CERTIFICATES]: (buf) => narwhal.handleIncomingCertificate(buf),
  });

  let _seq = opts.seq || 0;
  function submitTx(tx) {
    // Accept a prebuilt tx, or synthesize a minimal content-addressed one.
    const body = tx || {
      tx_type: "REGISTER_CONTENT", timestamp: T0, prev: [],
      data: { ctid: `tip://content/${nodeId}-${_seq}`, content_hash: shake256(`${nodeId}-${_seq}`), seq: _seq },
    };
    _seq += 1;
    if (!body.tx_id) body.tx_id = computeTxId(body);
    mempool.add(body);
    return body.tx_id;
  }

  return { nodeId, kp, dag, mempool, narwhal, bullshark, commitHandler, submitTx, committedGroups, getCommittee, seq: () => _seq, mods, dbPath: opts.dbPath || null };
}

// ── the cluster ────────────────────────────────────────────────────────────────

// activationMs: the activation for trees that take it as a config value (a time).
// modsFor(i): the module set node i runs (default this tree; see loadTree).
// committee: "static" (default) or "rotation" (see makeNode).
// dbDir: SQLite files in this directory instead of the in-memory store.
// startMs: the virtual clock's start (default just past genesis; a later time
// runs the cluster with every time-based activation up to then in force).
// backfill: run the node's real restart back-fill (consensus/backfill.js), its
// catch-up pulls served by syncPull from a connected peer.
// hexIds: node ids in the registry's tip://node/<16 hex> form (needed by
// records that name a node, e.g. NODE_ENDPOINT_UPDATED), else tip://node/n<i>.
// keyFor(i): node i's key pair (default a fresh one).
function createInProcessCluster({ nodeCount = 3, committeeSize = nodeCount, activationMs, modsFor = null, committee = "static", dbDir = null, startMs = T0, backfill = false, admitCert = null, hexIds = false, keyFor = null } = {}) {
  // Virtual clock: tests enable jest fake timers; pin the system clock so the
  // BFT-time floor is satisfied and nowMs() advances deterministically.
  if (typeof jest !== "undefined" && jest.setSystemTime) jest.setSystemTime(startMs);

  const bus = createBus();
  const rejections = new Set();
  const all = Array.from({ length: nodeCount }, (_, i) => {
    const kp = keyFor ? keyFor(i) : generateMLDSAKeypair();
    return { nodeId: hexIds ? `tip://node/${(i + 1).toString(16).padStart(16, "a")}` : `tip://node/n${i}`, ...kp };
  });
  const committeeIds = all.slice(0, committeeSize).map((m) => m.nodeId);
  const optsFor = (i) => ({
    activationMs, committee,
    dbPath: dbDir ? path.join(dbDir, `n${i}-${++_dbSeq}-${Math.random().toString(36).slice(2)}.db`) : null,
  });
  const nodes = all.map((m, i) => makeNode(m.nodeId, m, all, committeeIds, bus, rejections,
    (modsFor && modsFor(i)) || THIS_TREE, optsFor(i)));
  nodes.forEach((n) => n.narwhal.start());
  const backfills = new Map();     // node index -> back-fill instance
  const silent = new Set();        // nodes that never answer a catch-up pull
  const quietLog = { info() { }, warn() { }, debug() { }, error() { } };
  function attachBackfill(i) {
    if (!backfill) return;
    const old = backfills.get(i);
    if (old) old.stop();
    const { createBackfill } = require(path.join(SRC, "consensus", "backfill"));
    const n = nodes[i];
    const bf = createBackfill({
      narwhal: n.narwhal, bullshark: n.bullshark, log: quietLog,
      peers: () => all.map((m, k) => k).filter(k => k !== i && !bus.isPartitioned(all[k].nodeId) && !silent.has(k)),
      syncFromPeer: async (peer, { fromRound }) => {
        if (bus.isPartitioned(all[i].nodeId)) throw new Error("offline");
        return syncPull(i, peer, { fromRound, admitCert: admitCert ? (c, node) => admitCert(c, node) : null });
      },
    });
    backfills.set(i, bf);
    bf.start();
  }
  for (let i = 0; i < nodes.length; i++) attachBackfill(i);

  // Index helpers: setDelay accepts node indices or node-id strings.
  const idOf = (x) => (typeof x === "number" ? all[x].nodeId : x);
  const idxOf = (x) => (typeof x === "number" ? x : all.findIndex((m) => m.nodeId === x));

  async function tickRound() {
    bus.advanceTick();
    // Advance one round of virtual time so narwhal's scheduled _beginRound fires.
    await jest.advanceTimersByTimeAsync(CONSENSUS.ROUND_TIMEOUT_MS);
    await flush();
    await bus.drain();   // deliver this tick's messages + cascade (acks, certs, commits)
    await flush();
  }
  async function tickRounds(n) { for (let i = 0; i < n; i++) await tickRound(); }

  function stop() {
    for (const bf of backfills.values()) bf.stop();
    nodes.forEach((n) => { try { n.narwhal.stop(); } catch (_e) { /* ignore */ } });
    nodes.forEach((n) => { try { if (n.dag.close) n.dag.close(); } catch (_e) { /* ignore */ } });
  }

  // Replay every certificate ever broadcast to a (rejoining) node, the test
  // standing in for peer-sync's cert-tail fetch. Idempotent: certs the node
  // already has are ignored; the missing tail gets processed.
  async function feedCertTail(x) {
    const node = nodes[idxOf(x)];
    for (const buf of bus.certBufs) { try { node.narwhal.handleIncomingCertificate(buf); } catch (_e) { /* ignore */ } }
    await flush();
  }

  /**
   * Restart node x as a process restart does: the same database, fresh
   * narwhal, bullshark, mempool and commit handler built from it.
   */
  function restartNode(x, mods = null) {
    const i = idxOf(x);
    const old = nodes[i];
    try { old.narwhal.stop(); } catch (_e) { /* ignore */ }
    // Another module set (a node moved to another release): the database is
    // closed and opened again by that release, as a process restart does.
    if (mods && old.dbPath) {
      try { old.dag.close(); } catch (_e) { /* ignore */ }
      const n = makeNode(all[i].nodeId, all[i], all, committeeIds, bus, rejections, mods,
        { activationMs, committee, dbPath: old.dbPath, installed: true, committedGroups: old.committedGroups, seq: old.seq() });
      if (old.installedAt) n.installedAt = old.installedAt;
      nodes[i] = n;
      n.narwhal.start();
      attachBackfill(i);
      return n;
    }
    const n = makeNode(all[i].nodeId, all[i], all, committeeIds, bus, rejections, mods || old.mods,
      { activationMs, committee, dag: old.dag, committedGroups: old.committedGroups, seq: old.seq() });
    nodes[i] = n;
    n.narwhal.start();
    attachBackfill(i);
    return n;
  }

  /**
   * Catch-up pull, as sync-handler stores certificates: every certificate
   * the peer holds from `fromRound` on, in round order, through the same
   * admit check (the parent-quorum rule), saved straight to the DAG, then
   * the commit is driven (onCertsImported) and the parked anchor rechecked.
   */
  function syncPull(x, peer, { fromRound = 1, admitCert = null } = {}) {
    const node = nodes[idxOf(x)];
    const src = nodes[idxOf(peer)];
    let imported = 0, refused = 0, maxRound = 0;
    for (const c of src.dag.iterateCertsByRoundRange(fromRound, Number.MAX_SAFE_INTEGER)) {
      if (node.dag.getCertificate(c.hash)) continue;
      const refusal = admitCert ? admitCert(c, node) : null;
      if (refusal) { refused++; continue; }
      node.dag.saveCertificate(JSON.parse(JSON.stringify(c)));
      imported++;
      if (c.round > maxRound) maxRound = c.round;
    }
    if (imported > 0) {
      node.bullshark.driveCommit(maxRound);
      if (typeof node.bullshark.recheckParkedAnchor === "function") node.bullshark.recheckParkedAnchor();
    }
    return { imported, refused, maxRound };
  }

  /**
   * Snapshot-style install (SQLite clusters only): node x's database becomes
   * a copy of the peer's, cut as a snapshot is: certificates outside the
   * peer's last GC_DEPTH rounds up to its committed round dropped, node-local
   * tables (consensus_meta, mempool, rejections) emptied. Then the install
   * callbacks run as index.js runs them (narwhal.markSnapshotInstalled,
   * bullshark.alignToSnapshot, resetBftTimeFloor) on fresh processes.
   */
  function snapshotInstall(x, peer, mods = null) {
    if (!dbDir) throw new Error("snapshotInstall needs a SQLite cluster (dbDir)");
    const Database = require("better-sqlite3");
    const i = idxOf(x);
    const old = nodes[i];
    const src = nodes[idxOf(peer)];
    try { old.narwhal.stop(); } catch (_e) { /* ignore */ }
    // The joiner's own pending records stay with it (its mempool is node-local).
    let ownPending = [];
    try { ownPending = old.dag.getMempoolTxs(); } catch (_e) { ownPending = []; }
    // A running node keeps its sealed-but-uncommitted certificates' records
    // across an install (narwhal's sealed requeue); the new process here
    // gets them back as pending records instead.
    try {
      for (const c of old.dag.iterateCertsByRoundRange(1, Number.MAX_SAFE_INTEGER)) {
        if (c.author_node_id !== all[i].nodeId) continue;
        for (const tx of (c.batch && c.batch.txs) || []) if (tx && tx.tx_id) ownPending.push(tx);
      }
    } catch (_e) { /* ignore */ }
    try { old.dag.close(); } catch (_e) { /* ignore */ }
    const boundary = src.bullshark.lastCommittedRound();
    const index = src.bullshark.stats().consensusIndex;
    const file = path.join(dbDir, `n${i}-snap-${++_dbSeq}-${Math.random().toString(36).slice(2)}.db`);
    src.dag._store.db.prepare("VACUUM INTO ?").run(file);
    const db = new Database(file);
    const from = Math.max(1, boundary - (CONSENSUS.GC_DEPTH || 500));
    db.prepare("DELETE FROM certificates WHERE round > ? OR round < ?").run(boundary, from);
    for (const t of ["consensus_meta", "mempool", "tx_rejections"]) {
      try { db.prepare(`DELETE FROM ${t}`).run(); } catch (_e) { /* table may not exist */ }
    }
    db.close();
    const n = makeNode(all[i].nodeId, all[i], all, committeeIds, bus, rejections, mods || old.mods,
      { activationMs, committee, dbPath: file, installed: true, committedGroups: [], seq: old.seq() });
    // The node was installed from a snapshot: its own commit log restarts at the cut.
    n.installedAt = boundary;
    nodes[i] = n;
    n.narwhal.enterSyncMode();
    n.narwhal.markSnapshotInstalled(boundary, boundary);
    n.bullshark.alignToSnapshot(boundary, index, src.bullshark.detLastAnchorTime());
    n.bullshark.resetBftTimeFloor();
    const seen = new Set();
    for (const tx of ownPending) {
      if (seen.has(tx.tx_id)) continue;
      seen.add(tx.tx_id);
      try { if (!n.dag.getTx(tx.tx_id)) n.mempool.add(tx); } catch (_e) { /* ignore */ }
    }
    n.narwhal.start();
    attachBackfill(i);
    return { node: n, boundary, index };
  }

  return {
    nodes,
    all,
    bus,
    tickRound,
    tickRounds,
    setDelay: (from, to, ticks) => bus.setDelay(idOf(from), idOf(to), ticks),
    // Delay one gossip topic ("mempool" batches, "certificates") on one edge,
    // e.g. a node whose certificates land after its peers already moved on.
    setTopicDelay: (from, to, topic, ticks) => bus.setTopicDelay(idOf(from), idOf(to), topic, ticks),
    setJitter: (fn) => bus.setJitter(fn ? (a, b, t, n) => fn(idxOf(a), idxOf(b), t, n) : null),
    setTransform: (x, fn) => bus.setTransform(idOf(x), fn),
    setTap: (x, fn) => bus.setTap(idOf(x), fn),
    inject: (from, to, topic, buf) => bus.inject(idOf(from), idOf(to), topic, buf),
    partition: (x) => bus.partition(idOf(x)),
    heal: (x) => bus.heal(idOf(x)),
    feedCertTail,
    restartNode,
    silenceSync: (x) => silent.add(idxOf(x)),
    syncPull,
    snapshotInstall,
    commitHandlerRejections: rejections,
    stop,
  };
}

module.exports = { createInProcessCluster, loadTree, indexCertificates, THIS_TREE };
