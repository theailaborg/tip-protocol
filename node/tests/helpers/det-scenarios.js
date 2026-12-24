/**
 * @file tests/helpers/det-scenarios.js
 * @description Seeded fault scenarios for the deterministic commit rule, run
 * on the in-process cluster (real narwhal, bullshark and commit handler).
 * Every scenario crosses the activation round and stays past it for many
 * waves. runScenario() returns the checks it made, so the committed tests and
 * the seed sweep (scripts/det-commit-sweep.sh) share one definition of a pass:
 *
 *   anchors   every honest node applied the same anchors, waves, indexes and
 *             anchor times, in the same order
 *   rows      the same commit rows (history digest) from the activation on
 *   groups    the same committed groups of records, in the same order
 *   state     the same state root at the end
 *   certs     no honest certificate refused, and every honest certificate
 *             stored on every honest node
 *   txs       every record submitted to an honest node is on every honest
 *             node or explicitly refused (exclusions are listed)
 *   live      the commit never stops while a quorum is up: every honest
 *             node ends within a few rounds of the newest round, and the
 *             longest stretch without a new anchor is reported
 *
 * Tests using it mock shared/crypto with tests/helpers/fast-crypto.js.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const os = require("os");
const fs = require("fs");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { shake256, mldsaSign, canonicalJson, signTransaction, computeTxId } = require(path.join(SHARED, "crypto"));
const { TX_TYPES } = require(path.join(SHARED, "constants"));
const { nowMs } = require(path.join(SHARED, "time"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { thresholds } = require(path.join(SHARED, "quorum"));
const { encode, decode } = require(path.join(SRC, "network", "proto"));
const { serializeCertificate, deserializeCertificate, serializeBatch, deserializeBatch, serializeBatchAck, deserializeBatchAck } = require(path.join(SRC, "consensus", "certificate-codec"));
const certificateMod = require(path.join(SRC, "consensus", "certificate"));
const { historyDigest } = require(path.join(SRC, "consensus", "history-digest"));
const { buildRotationTx } = require(path.join(SRC, "consensus", "rotation-coordinator"));
const { parentQuorumRefusal } = require(path.join(SRC, "consensus", "parent-quorum"));
const { createInProcessCluster } = require(path.join(__dirname, "cluster"));
const { fastKeypair } = require(path.join(__dirname, "fast-crypto"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const START_MS = Date.UTC(2026, 11, 20, 12, 0, 0);
const SCENARIOS = [
  "normal", "far", "oneway", "cutoff_replay", "cutoff_sync", "cutoff_snapshot",
  "restart_one", "restart_all", "crash", "byz_withhold", "byz_short", "rotation", "heavy", "suppress",
  "byz_equivocate", "rotation_stall",
];
// rotation_stall: a committee change (one node swapped in) enters the mempools while every leader's
// certificates arrive late, and stays late until past the change's effective round, so no wave before
// it can commit. Every node refuses the change and goes on with the committee in force; the same change
// proposed again later takes effect.
// byz_equivocate (in the pass set): a Byzantine committee member that, from
// the round before the activation, sends two different batches for one round
// (another parent set, or other records) to two halves of the honest nodes,
// and sometimes both to one node; from the activation it also sends the half
// that got the other batch its certificate rewritten onto the other parent
// set with the same acks (the hole acks over the bare batch left open); it
// seals the other batch too if its half alone acks it to a quorum, withholds
// its certificate from some nodes, and answers catch-up pulls with what it
// holds. byz_collude (seven nodes, f = 2): the same, plus a second Byzantine
// member that acks both batches of every round.
// Measured, not in the pass set: byz_equivocate_early runs the rewritten
// certificates from two rounds before the activation, where main's rule
// still applies and acks still do not cover the parents.
const EXTRA_SCENARIOS = ["byz_collude", "byz_equivocate_early"];

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ── Byzantine certificate rewriting (fast-crypto signatures only) ──────────────

function reforge(cert, parents, privateKey) {
  const c = { ...cert, parent_hashes: [...parents] };
  const sortedParents = [...c.parent_hashes].sort().join(",");
  const sortedAckers = (c.acknowledgments || []).map(a => a.acker_node_id).sort().join(",");
  c.hash = shake256(`cert:${c.round}:${c.author_node_id}:${c.batch.hash}:${sortedParents}:${sortedAckers}:${c.timestamp}`);
  c.signature = mldsaSign(c.hash, privateKey);
  return c;
}

/**
 * A node that withholds its votes: at every vote round its certificate drops
 * the anchor from its parents (keeping a parent quorum, so it stays valid).
 * mode "short": every certificate from the activation names a single parent.
 * Rewritten hashes are substituted in later parents so its chain stays whole.
 */
function byzantineTransform(cluster, byzIdx, mode, activation) {
  const kp = cluster.all[byzIdx];
  const renamed = new Map();      // own original hash -> rewritten
  const cache = new Map();        // original buf -> rewritten buf
  return (topic, buf) => {
    if (topic !== "certificates") return buf;
    if (cache.has(buf)) return cache.get(buf);
    let cert;
    try { cert = deserializeCertificate(decode("Certificate", buf)); } catch { return buf; }
    if (cert.author_node_id !== kp.nodeId || cert.round < activation - 2) { cache.set(buf, buf); return buf; }
    let parents = (cert.parent_hashes || []).map(h => renamed.get(h) || h);
    const node = cluster.nodes[byzIdx];
    if (mode === "short") {
      parents = parents.slice(0, 1);
    } else if (cert.round % 2 === 0) {
      const committee = node.getCommittee(cert.round - 1);
      const leader = committee[Math.floor((cert.round - 2) / 2) % committee.length];
      const anchor = node.dag.getCertificateByAuthorRound(leader, cert.round - 1);
      const kept = anchor ? parents.filter(h => h !== anchor.hash) : parents;
      if (kept.length >= thresholds(node.getCommittee(cert.round - 1).length).Q) parents = kept;
    }
    const forged = reforge(cert, parents, kp.privateKey);
    renamed.set(cert.hash, forged.hash);
    const out = encode("Certificate", serializeCertificate(forged));
    cache.set(buf, out);
    return out;
  };
}

/**
 * The equivocating member (see byz_equivocate above). Every honest node that
 * acks two different batches of the adversary for one round is reported
 * (an honest acker must never do it).
 */
function equivocator(cluster, byzIdx, { colluderIdx = null, rand, fromRound, forgeFrom }) {
  const all = cluster.all;
  const kp = all[byzIdx];
  const node = () => cluster.nodes[byzIdx];
  const honest = all.map((m, i) => i).filter(i => i !== byzIdx && i !== colluderIdx);
  const st = {
    rounds: 0, conflicting_batches: 0, both_to_one: 0, forged_certs: 0, other_certs_sealed: 0,
    withheld: 0, acks_seen: 0, honest_double_acks: [],
  };
  const split = new Map();          // round -> Set of honest indices in the second half
  const variants = new Map();       // round -> { orig, alt, origHash, altHash, altParents }
  const acksFor = new Map();        // batch hash -> Map(acker -> ack)
  const ackedBy = new Map();        // `${round}|${acker}` -> batch hash
  const renamed = new Map();        // own original cert hash -> rewritten (forged chain)
  const out = new Map();            // `${origBuf id}|${to}` -> buf
  const roundOfHash = new Map();
  const sealedAlt = new Set();
  let bufSeq = 0;
  const bufId = new WeakMap();
  const idOf = (b) => { if (!bufId.has(b)) bufId.set(b, ++bufSeq); return bufId.get(b); };
  const indexOfId = (id) => all.findIndex(m => m.nodeId === id);

  function halves(round) {
    if (!split.has(round)) {
      const second = new Set();
      for (const i of honest) if (rand() < 0.5) second.add(i);
      if (second.size === 0) second.add(honest[Math.floor(rand() * honest.length)]);
      if (second.size === honest.length) second.delete(honest[0]);
      split.set(round, second);
      st.rounds++;
    }
    return split.get(round);
  }

  function leaderAt(n, round) {
    const committee = n.getCommittee(round);
    return committee[Math.floor((round - 1) / 2) % committee.length];
  }

  /** The other batch for this round: another parent set where it can, else other records. */
  function otherBatch(batch) {
    const n = node();
    const bound = certificateMod.parentsBoundAt(batch.round);
    let parents = bound ? [...(batch.parent_hashes || [])] : null;
    let txs = batch.txs || [];
    let changed = false;
    if (bound && parents.length > 0) {
      const q = thresholds(n.getCommittee(batch.round - 1).length).Q;
      if (parents.length - 1 >= q) {
        // At a vote round drop the anchor (a vote that counts on one half only).
        let drop = null;
        if (batch.round % 2 === 0) {
          const anchor = n.dag.getCertificateByAuthorRound(leaderAt(n, batch.round - 1), batch.round - 1);
          if (anchor && parents.includes(anchor.hash)) drop = anchor.hash;
        }
        if (!drop) {
          const others = parents.filter(h => { const c = n.dag.getCertificate(h); return !c || c.author_node_id !== kp.nodeId; });
          if (others.length) drop = others[Math.floor(rand() * others.length)];
        }
        if (drop) { parents = parents.filter(h => h !== drop); changed = true; }
      }
    }
    if (!changed) {
      if (txs.length > 0) txs = txs.slice(0, txs.length - 1);
      else if (st.quiet) return null;   // settling: no new records
      else txs = [endpointTxFor(cluster, byzIdx)];
    }
    const alt = { round: batch.round, author_node_id: kp.nodeId, txs, hash: null, signature: null };
    if (bound) alt.parent_hashes = [...parents].sort();
    alt.hash = certificateMod.batchHashOf(alt.round, alt.author_node_id, alt.txs, alt.parent_hashes, bound);
    alt.signature = mldsaSign(alt.hash, kp.privateKey);
    return alt;
  }

  function ackBuf(ack) { return encode("BatchAck", serializeBatchAck(ack)); }

  function noteAck(ack) {
    const r = roundOfHash.get(ack.batch_hash);
    if (r === undefined) return;
    st.acks_seen++;
    if (!acksFor.has(ack.batch_hash)) acksFor.set(ack.batch_hash, new Map());
    acksFor.get(ack.batch_hash).set(ack.acker_node_id, ack);
    const ai = indexOfId(ack.acker_node_id);
    if (ai >= 0 && ai !== byzIdx && ai !== colluderIdx) {
      const k = `${r}|${ack.acker_node_id}`;
      const prev = ackedBy.get(k);
      if (prev && prev !== ack.batch_hash) st.honest_double_acks.push({ round: r, acker: ai });
      ackedBy.set(k, ack.batch_hash);
    }
    trySealOther(r);
  }

  // The other batch acked to a quorum by its half (and the colluder): seal it
  // and send it to that half.
  function trySealOther(r) {
    const v = variants.get(r);
    if (!v || sealedAlt.has(r)) return;
    const n = node();
    const committee = new Set(n.getCommittee(r));
    const acks = [...(acksFor.get(v.altHash) || new Map()).values()].filter(a => committee.has(a.acker_node_id));
    if (acks.length < thresholds(committee.size).Q) return;
    sealedAlt.add(r);
    const parents = v.alt.parent_hashes || n.dag.getCertificatesByRound(r - 1).map(c => c.hash);
    let cert;
    try { cert = certificateMod.createCertificate(r, kp.nodeId, v.alt, acks, parents, kp.privateKey); } catch { return; }
    st.other_certs_sealed++;
    const buf = encode("Certificate", serializeCertificate(cert));
    for (const i of halves(r)) cluster.inject(byzIdx, i, "certificates", buf);
  }

  // Every ack the Byzantine node receives (direct stream or gossip).
  cluster.setTap(byzIdx, (channel, buf) => {
    if (channel !== "consensus" && !String(channel).includes("consensus-ack/")) return;
    try { noteAck(deserializeBatchAck(decode("BatchAck", buf))); } catch { /* not an ack */ }
  });

  // The colluder acks every batch of the Byzantine author it hears of.
  function colludeAck(batch) {
    if (colluderIdx == null) return;
    const c = all[colluderIdx];
    const ack = certificateMod.createBatchAck(batch.hash, c.nodeId, nowMs(), c.privateKey);
    noteAck(ack);
    if (batch.hash === variants.get(batch.round)?.origHash) cluster.inject(colluderIdx, byzIdx, "consensus", ackBuf(ack));
  }

  const transform = (topic, buf, toId) => {
    const to = indexOfId(toId);
    const key = `${idOf(buf)}|${to}`;
    if (out.has(key)) return out.get(key);
    let res = buf;
    if (topic === "mempool") {
      let batch = null;
      try { batch = deserializeBatch(decode("Batch", buf)); } catch { batch = null; }
      if (batch && batch.author_node_id === kp.nodeId && batch.round >= fromRound && to !== colluderIdx) {
        let v = variants.get(batch.round);
        if (!v || v.origHash !== batch.hash) {
          const alt = otherBatch(batch);
          if (!alt) { out.set(key, buf); return buf; }
          v = { orig: batch, alt, origHash: batch.hash, altHash: alt.hash, altBuf: encode("Batch", serializeBatch(alt)) };
          variants.set(batch.round, v);
          roundOfHash.set(batch.hash, batch.round);
          roundOfHash.set(alt.hash, batch.round);
          st.conflicting_batches++;
          colludeAck(batch);
          colludeAck(alt);
          // Both batches to one node of the first half, a moment later.
          const first = honest.filter(i => !halves(batch.round).has(i));
          if (first.length && rand() < 0.5) {
            const i = first[Math.floor(rand() * first.length)];
            cluster.inject(byzIdx, i, "mempool", v.altBuf);
            st.both_to_one++;
          }
        }
        if (halves(batch.round).has(to)) res = v.altBuf;
      }
    } else if (topic === "certificates") {
      let cert = null;
      try { cert = deserializeCertificate(decode("Certificate", buf)); } catch { cert = null; }
      if (cert && cert.author_node_id === kp.nodeId && cert.round >= fromRound && to !== colluderIdx) {
        if (rand() < 0.2) { st.withheld++; res = null; }
        else if (halves(cert.round).has(to)) {
          const v = variants.get(cert.round);
          if (sealedAlt.has(cert.round)) {
            res = null;   // that half has the other batch's certificate
          } else if (cert.round >= forgeFrom) {
            // The old hole: the same acks under the other parent set.
            const parents = (v && v.alt.parent_hashes) ? v.alt.parent_hashes
              : (cert.parent_hashes || []).map(h => renamed.get(h) || h).slice(0, Math.max(1, (cert.parent_hashes || []).length - 1));
            const forged = reforge(cert, parents.map(h => renamed.get(h) || h), kp.privateKey);
            renamed.set(cert.hash, forged.hash);
            st.forged_certs++;
            res = encode("Certificate", serializeCertificate(forged));
          }
        }
      }
    }
    out.set(key, res);
    if (out.size > 200000) out.clear();
    return res;
  };
  cluster.setTransform(byzIdx, transform);
  return st;
}

function endpointTxFor(cluster, i) { return endpointTx(cluster, i); }

// ── committee rotation through a real COMMITTEE_ROTATION record ────────────────

function rotationTx(cluster, signerIdxs, { rotation_number, effective_round, members }) {
  const all = cluster.all;
  const newCommittee = members.map(i => ({ node_id: all[i].nodeId, public_key: all[i].publicKey }))
    .sort((a, b) => (a.node_id < b.node_id ? -1 : a.node_id > b.node_id ? 1 : 0));
  const payload_hash = shake256(canonicalJson({ rotation_number, effective_round, committee: newCommittee }));
  const signers = signerIdxs.map(i => all[i]).sort((a, b) => (a.nodeId < b.nodeId ? -1 : 1));
  const sigs = signers.map(s => mldsaSign(`rotation:${payload_hash}:${s.nodeId}`, s.privateKey));
  return buildRotationTx(cluster.nodes[0].dag,
    { rotation_number, effective_round, new_committee: newCommittee, payload_hash },
    signers.map(s => s.nodeId), sigs);
}

// ── load: records whose outcome depends on their order ────────────────────────

/**
 * A NODE_ENDPOINT_UPDATED record signed by node i for itself, chained on the
 * node's own latest record as its DAG sees it. Several in flight for one node
 * share a chain head, so which one commits (and which are refused) depends on
 * the committed order: two nodes ordering differently end on different state.
 */
let _endpointSeq = 0;
function endpointTx(cluster, i) {
  const node = cluster.nodes[i];
  const id = cluster.all[i].nodeId;
  const k = ++_endpointSeq;
  const data = { node_id: id, api_endpoint: `https://n${i}-${k}.example.com` };
  const body = {
    tx_type: TX_TYPES.NODE_ENDPOINT_UPDATED,
    timestamp: nowMs() + (k % 1000),
    prev: node.dag.prevFor(TX_TYPES.NODE_ENDPOINT_UPDATED, data),
    data,
  };
  body.tx_id = computeTxId(body);
  return signTransaction(body, cluster.all[i].privateKey);
}

// ── one run ─────────────────────────────────────────────────────────────────

/**
 * @param {string} name     one of SCENARIOS
 * @param {Object} o
 * @param {number} o.seed
 * @param {number} [o.nodeCount=6]
 * @param {number} [o.activation=21]  activation round (odd)
 * @param {number} [o.past=120]       rounds run past the activation
 * @param {Function} [o.modsFor]      module set per node (liveness comparison)
 * @param {number} [o.activationMs]   for trees that take a time
 * @param {boolean} [o.checks=true]   false: only the liveness counts
 * @returns {Promise<Object>} { name, seed, nodeCount, ok, failures, info }
 */
async function runScenario(name, o = {}) {
  const seed = o.seed || 1;
  const N = o.nodeCount || 6;
  // Rotation: a later activation, so the first rotation commits well before it.
  const R = o.activation || (name === "rotation" || name === "rotation_stall" ? 41 : 21);
  const past = o.past || 120;
  const rand = rng(seed * 7919 + N * 104729 + SCENARIOS.indexOf(name) * 1299709);
  const failures = [];
  const info = {};
  _endpointSeq = 0;   // the same records, run after run (fleets are compared record for record)
  const fail = (what, detail) => failures.push(detail === undefined ? what : `${what}: ${typeof detail === "string" ? detail : JSON.stringify(detail)}`);

  // envActivation: the activation the nodes of this tree see (default R;
  // null: none set, the release default; a number: set but maybe never reached).
  if (o.envActivation === null) delete process.env[ENV];
  else process.env[ENV] = String(o.envActivation !== undefined ? o.envActivation : R);
  let dbDir = null;
  if (name === "cutoff_snapshot") dbDir = fs.mkdtempSync(path.join(os.tmpdir(), "det-sim-"));
  const rotation = name === "rotation";
  const rotStall = name === "rotation_stall";
  // Rotation: one node starts outside the committee; the rotations swap it in and back out.
  const committeeSize = rotation || rotStall ? N - 1 : N;
  const cluster = createInProcessCluster({
    nodeCount: N, committeeSize, committee: rotation || rotStall ? "rotation" : "static", dbDir,
    modsFor: o.modsFor || null, activationMs: o.activationMs,
    // Today's clock, so every time-based rule in force on the network today
    // (the sealed-record requeue among them) is in force here too.
    startMs: o.startMs || START_MS,
    // The node's own recovery: the restart back-fill pulls missing parents
    // from a peer through the same admit rule as catch-up sync.
    backfill: o.backfill !== false,
    hexIds: true,
    // The same keys run after run (stand-in signatures), so fleets compare record for record.
    keyFor: (i) => fastKeypair(`${name}|${seed}|${N}|${i}`),
    admitCert: o.admitCert === null ? null : (c, node) => parentQuorumRefusal(c, { getCertificate: (h) => node.dag.getCertificate(h), committeeAt: node.getCommittee }),
  });

  const LEAD = CONSENSUS.ROTATION_ACTIVATION_LEAD_ROUNDS;
  // Rotation schedule. None takes effect in the hold [R - LEAD, R + 2 x LEAD): one proposed before R
  // and taking effect past it is refused alike everywhere. Past R the proposer's lead is 2 x LEAD.
  const RS = {
    heldAt: R - 30, heldEff: R + 9,
    firstAt: R + 20, firstEff: R + 20 + 2 * LEAD,
    closeAt: R + 20 + LEAD + 40, closeEff: R + 20 + 2 * LEAD + 20,
    secondAt: R + 20 + LEAD + 80, secondEff: R + 20 + 2 * LEAD + 110,
  };
  // rotation_stall: leaders late from before the record is batched until past its effective round.
  const SS = {
    lateFrom: R + 16, recordAt: R + 20, eff: R + 20 + 2 * LEAD, lateTo: R + 20 + 2 * LEAD + 14,
    againAt: R + 160, againEff: R + 160 + 2 * LEAD,
  };
  let rounds = R + past;
  if (rotation) rounds = Math.max(rounds, RS.secondEff + 30);
  if (rotStall) rounds = Math.max(rounds, SS.againEff + 30);

  const down = new Set();          // honest nodes currently cut off or stopped
  const excluded = new Set();      // nodes not held to the checks (crashed, Byzantine)
  const VICTIM = N - 1;            // the node faults happen to
  const submitted = [];            // { id, node, round }
  const exclusions = [];           // { id, why }
  let snapshotted = null;          // { node, boundary }
  const progress = [];             // per round: newest anchor round any live honest node applied

  // Static faults.
  if (name === "far") for (let i = 0; i < N; i++) if (i !== VICTIM) { cluster.setDelay(VICTIM, i, 1); cluster.setDelay(i, VICTIM, 1); }
  if (name === "oneway") cluster.setDelay(1, 0, 3);
  if (name === "crash") { /* from round R - 6, see below */ }
  if (name === "byz_withhold" || name === "byz_short") {
    excluded.add(VICTIM);
    cluster.setTransform(VICTIM, byzantineTransform(cluster, VICTIM, name === "byz_short" ? "short" : "withhold", R));
    // It answers no catch-up pull (it would hand out its own originals).
    cluster.silenceSync(VICTIM);
  }
  let byz = null;
  if (name === "byz_equivocate" || name === "byz_collude" || name === "byz_equivocate_early") {
    excluded.add(VICTIM);
    const colluderIdx = name === "byz_collude" ? N - 2 : null;
    if (colluderIdx != null) excluded.add(colluderIdx);
    byz = equivocator(cluster, VICTIM, {
      colluderIdx, rand, fromRound: R - 2, forgeFrom: name === "byz_equivocate_early" ? R - 2 : R,
    });
  }
  // Message jitter: one in five messages a tick late, so arrival orders differ by node.
  // Drawn per message (edge, tick, n-th on the edge), not from the shared stream, so
  // two fleets that send the same messages see the same delays.
  const jitterSalt = `${seed}|${N}|${name}`;
  cluster.setJitter((a, b, t, n) => {
    if (a === b) return 0;
    const x = parseInt(shake256(`${jitterSalt}|${a}|${b}|${t}|${n}`).slice(0, 8), 16) / 0x100000000;
    return x < 0.2 ? 1 : 0;
  });

  const cutFrom = R + 10, cutTo = R + 50;
  const perRound = name === "heavy" ? 25 : 2;
  const rot = { held: null, first: null, tooClose: null, second: null, stalled: null, again: null };

  // Events fire on DAG rounds (the newest round a live honest node is at), not on ticks.
  // Records a node held in its own uncertified batch when its process
  // stopped: the mempool drops a record when it batches it, so a restart
  // forgets it (main does the same; this is not the commit rule).
  const inFlightAtStop = new Map();   // tx id -> node
  const noteStop = (i, why = "restart") => {
    // Records in a certificate some other node holds are safe; records only in
    // the stopping node's own certificates (sealed, never delivered) or in no
    // certificate at all are at the mercy of the restart.
    const inCerts = new Set();
    const onlyHere = new Set();
    for (let k = 0; k < cluster.nodes.length; k++) {
      for (const c of cluster.nodes[k].dag.iterateCertsByRoundRange(1, Number.MAX_SAFE_INTEGER)) {
        for (const tx of (c.batch && c.batch.txs) || []) {
          if (k === i && !cluster.nodes.some((m, j) => j !== i && m.dag.getCertificate(c.hash))) onlyHere.add(tx.tx_id);
          else inCerts.add(tx.tx_id);
        }
      }
    }
    const n = cluster.nodes[i];
    for (const s of submitted) {
      if (s.node !== i || n.dag.getTx(s.id) || inCerts.has(s.id)) continue;
      if (!onlyHere.has(s.id) && typeof n.dag.getMempoolTx === "function" && n.dag.getMempoolTx(s.id)) continue;
      inFlightAtStop.set(s.id, onlyHere.has(s.id) ? `${why}-sealed` : why);
    }
  };
  const fired = new Set();
  let cur = 0;
  const at = (key, round) => { if (fired.has(key) || cur < round) return false; fired.add(key); return true; };
  const liveHonestIdx = () => [...Array(N).keys()].filter(i => !excluded.has(i) && !down.has(i));
  const sample = () => {
    const live = liveHonestIdx();
    cur = Math.max(...live.map(i => cluster.nodes[i].narwhal.currentRound()));
    const ref = cluster.nodes[live[0]].bullshark;
    progress.push({
      round: cur, committed: Math.max(...live.map(i => cluster.nodes[i].bullshark.lastCommittedRound())),
      ref: live[0], refAnchors: ref.stats().metrics.anchors_committed, refCommitted: ref.lastCommittedRound(),
    });
  };
  const maxTicks = rounds * 4;

  try {
    for (let t = 1; cur < rounds && t <= maxTicks; t++) {
      // Reshuffle a few ordinary link delays (0 or 1 tick) now and then.
      if (t % 7 === 0) {
        for (let k = 0; k < 3; k++) {
          const a = Math.floor(rand() * N), b = Math.floor(rand() * N);
          if (a === b || ((name === "far") && (a === VICTIM || b === VICTIM)) || (name === "oneway" && a === 1 && b === 0)) continue;
          cluster.setDelay(a, b, Math.floor(rand() * 2));
        }
      }

      // Scenario events.
      if (name === "crash" && at("crash", R - 6)) { cluster.partition(VICTIM); excluded.add(VICTIM); }
      if (name.startsWith("cutoff_") && at("cut", cutFrom)) { cluster.partition(VICTIM); down.add(VICTIM); }
      if (name.startsWith("cutoff_") && at("back", cutTo)) {
        cluster.heal(VICTIM);
        if (name === "cutoff_replay") await cluster.feedCertTail(VICTIM);
        if (name === "cutoff_sync") {
          const admit = (c, node) => parentQuorumRefusal(c, { getCertificate: (h) => node.dag.getCertificate(h), committeeAt: node.getCommittee });
          info.sync = cluster.syncPull(VICTIM, 0, { fromRound: Math.max(1, cutFrom - 5), admitCert: admit });
        }
        if (name === "cutoff_snapshot") {
          noteStop(VICTIM, "install");
          const r = cluster.snapshotInstall(VICTIM, 0);
          snapshotted = { node: VICTIM, boundary: r.boundary };
          info.snapshot = { boundary: r.boundary, index: r.index };
          await cluster.feedCertTail(VICTIM);
          // Peer-sync's step once the tail is in: the node goes ready.
          r.node.narwhal.exitSyncMode(Math.max(...cluster.nodes.map(n => n.narwhal.currentRound())));
        }
        down.delete(VICTIM);
      }
      if (name === "restart_one") {
        // Down for a few rounds starting mid-wave, then a process restart.
        if (at("down", R + 15)) { cluster.partition(VICTIM); down.add(VICTIM); }
        if (at("up", R + 19)) { noteStop(VICTIM); cluster.restartNode(VICTIM); cluster.heal(VICTIM); down.delete(VICTIM); await cluster.feedCertTail(VICTIM); }
        if (at("hot", R + 61)) { noteStop(2); cluster.restartNode(2); }   // a restart with no downtime, mid-wave
      }
      if (name === "restart_all" && (at("all1", R - 2) || at("all2", R + 15))) {
        // Every process restarts at once (twice: just before and after the activation).
        for (let i = 0; i < N; i++) noteStop(i);
        for (let i = 0; i < N; i++) cluster.restartNode(i);
      }
      if (rotation) {
        const live = [...Array(N - 1).keys()];
        const swapIn = [...Array(N - 2).keys(), N - 1];
        if (at("rotheld", RS.heldAt)) {
          // Proposed under the old rule, takes effect past the activation: in the hold, refused alike.
          rot.held = rotationTx(cluster, live, { rotation_number: 1, effective_round: RS.heldEff, members: swapIn });
          for (const n of cluster.nodes) n.mempool.add(JSON.parse(JSON.stringify(rot.held)));
        }
        if (at("rot1", RS.firstAt)) {
          rot.first = rotationTx(cluster, live, { rotation_number: 1, effective_round: RS.firstEff, members: swapIn });
          for (const n of cluster.nodes) n.mempool.add(JSON.parse(JSON.stringify(rot.first)));
        }
        if (at("rot2close", RS.closeAt)) {
          // Too close to its commit round: refused on every node alike.
          rot.tooClose = rotationTx(cluster, swapIn, { rotation_number: 2, effective_round: RS.closeEff, members: live });
          for (const n of cluster.nodes) n.mempool.add(JSON.parse(JSON.stringify(rot.tooClose)));
        }
        if (at("rot2", RS.secondAt)) {
          rot.second = rotationTx(cluster, swapIn, { rotation_number: 2, effective_round: RS.secondEff, members: live });
          for (const n of cluster.nodes) n.mempool.add(JSON.parse(JSON.stringify(rot.second)));
        }
      }

      if (rotStall) {
        const live = [...Array(N - 1).keys()];
        const swapIn = [...Array(N - 2).keys(), N - 1];
        if (at("rsrec", SS.recordAt)) {
          rot.stalled = rotationTx(cluster, live, { rotation_number: 1, effective_round: SS.eff, members: swapIn });
          for (const n of cluster.nodes) n.mempool.add(JSON.parse(JSON.stringify(rot.stalled)));
        }
        if (at("rsagain", SS.againAt)) {
          rot.again = rotationTx(cluster, live, { rotation_number: 1, effective_round: SS.againEff, members: swapIn });
          for (const n of cluster.nodes) n.mempool.add(JSON.parse(JSON.stringify(rot.again)));
        }
      }

      if (rotStall) {
        // The wave's leader is flooded through its propose and vote rounds: its batches and
        // certificates arrive late (its acks still go out), so the rest seal the wave without it.
        const on = cur >= SS.lateFrom && cur < SS.lateTo;
        const committeeNow = cluster.nodes[0].getCommittee(cur);
        const late = committeeNow[Math.floor((cur - 1) / 2) % committeeNow.length];
        cluster.all.forEach((m, a) => {
          for (let b = 0; b < N; b++) {
            if (a === b) continue;
            for (const topic of ["mempool", "certificates"]) cluster.setTopicDelay(a, b, topic, on && m.nodeId === late ? 8 : 0);
          }
        });
      }

      if (name === "suppress") {
        const on = cur >= R + 10 && cur < R + 10 + (o.suppressRounds || 70);
        const ids = cluster.all.map((m) => m.nodeId);
        const committeeNow = cluster.nodes[0].getCommittee(cur);
        const w = Math.floor((cur - 1) / 2);
        const leaders = new Set([committeeNow[w % committeeNow.length], committeeNow[(w + 1) % committeeNow.length]]);
        for (let a = 0; a < N; a++) for (let b = 0; b < N; b++) {
          if (a !== b) cluster.setTopicDelay(a, b, "certificates", on && leaders.has(ids[a]) ? (o.suppressTicks || 8) : 0);
        }
      }

      // Load: records enter at live honest nodes.
      const liveHonest = liveHonestIdx();
      for (let k = 0; k < perRound; k++) {
        const i = liveHonest[Math.floor(rand() * liveHonest.length)];
        // Mostly order-sensitive state changes, some records the schema refuses.
        const tx = rand() < 0.75 ? endpointTx(cluster, i) : null;
        submitted.push({ id: cluster.nodes[i].submitTx(tx), node: i, round: cur, kind: tx ? "endpoint" : "invalid" });
      }
      await cluster.tickRound();
      sample();
    }
    info.ticks = progress.length;

    // Heal every link and settle with no new records.
    for (let a = 0; a < N; a++) for (let b = 0; b < N; b++) if (a !== b) cluster.setDelay(a, b, 0);
    cluster.setJitter(null);
    if (name === "far" || name === "oneway") { /* healed above */ }
    // Long enough for the sealed-record requeue (30 rounds) and its commit.
    if (byz) byz.quiet = true;
    for (let t = 0; t < (o.settle || 80); t++) { await cluster.tickRound(); sample(); }
    // Then until every honest node has applied the same last anchor (the
    // end state is compared node for node; rows and digests are compared
    // up to the last anchor all of them applied either way).
    {
      const hon = [...Array(N).keys()].filter(i => !excluded.has(i));
      for (let t = 0; t < 40 && new Set(hon.map(i => cluster.nodes[i].bullshark.lastCommittedRound())).size > 1; t++) {
        await cluster.tickRound(); sample();
      }
    }

    const honest = [...Array(N).keys()].filter(i => !excluded.has(i));
    const H = honest.map(i => cluster.nodes[i]);
    if (rotation) info.rot_ids = { held: rot.held && rot.held.tx_id, first: rot.first && rot.first.tx_id, tooClose: rot.tooClose && rot.tooClose.tx_id, second: rot.second && rot.second.tx_id };
    if (o.checks === false) return { name, seed, nodeCount: N, cluster, honest, progress, info };

    // ── anchors ──
    const det = H.map(n => n.bullshark.stats().deterministic);
    if (det.some(d => !d)) fail("anchors", "rule not active");
    const lastWave = Math.min(...det.map(d => (d ? d.last_applied_wave : -1)));
    info.last_wave = lastWave;
    info.activation_wave = (R - 1) / 2;
    info.waves_past_activation = lastWave - (R - 1) / 2;
    if (lastWave < (R - 1) / 2 + Math.floor(past / 3)) fail("live", `only ${lastWave - (R - 1) / 2} waves applied past the activation`);
    const appliedMap = H.map(n => new Map(n.bullshark.detAppliedAnchors().map(a => [a.wave, `${a.anchor}|${a.index}|${a.time}`])));
    const firstWave = Math.max(...H.map(n => { const a = n.bullshark.detAppliedAnchors(); return a.length ? a[0].wave : Infinity; }));
    let anchorsCompared = 0;
    for (let k = 1; k < H.length; k++) {
      for (let w = firstWave; w <= lastWave; w++) {
        const x = appliedMap[0].get(w), y = appliedMap[k].get(w);
        if (x !== y) { fail("anchors", { node: honest[k], wave: w, ref: x || null, got: y || null }); break; }
      }
    }
    for (let w = firstWave; w <= lastWave; w++) if (appliedMap[0].has(w)) anchorsCompared++;
    info.anchors_compared = anchorsCompared;
    info.anchors_linked = H[0].bullshark.stats().metrics.anchors_committed_linked;
    info.waves_skipped = (lastWave - firstWave + 1) - anchorsCompared;

    // ── rows ──
    const upto = Math.min(...H.map(n => n.bullshark.lastCommittedRound()));
    const digests = H.map(n => historyDigest(n.dag, R, upto));
    if (new Set(digests.map(d => d.digest)).size !== 1) {
      const rowsOf = (n) => n.dag.getCommitsInRoundRange(R, upto, 100000).map(c => `${c.round}|${c.consensus_index}|${c.anchor_cert_hash}|${c.leader_node_id}|${c.state_merkle_root}|${c.txs_merkle_root}`);
      const ref = rowsOf(H[0]);
      for (let k = 1; k < H.length; k++) {
        const got = rowsOf(H[k]);
        const at = ref.findIndex((x, j) => x !== got[j]);
        if (at >= 0 || got.length !== ref.length) fail("rows", { node: honest[k], at, ref: ref[at] || null, got: got[at] || null, lengths: [ref.length, got.length] });
      }
      if (failures.every(f => !f.startsWith("rows"))) fail("rows", digests.map(d => d.digest.slice(0, 12)));
    }
    info.commit_rows = digests[0].count;

    // ── groups (nodes that did not install a snapshot) ──
    const groupNodes = honest.filter(i => !snapshotted || snapshotted.node !== i);
    const groups = groupNodes.map(i => cluster.nodes[i].committedGroups.filter(g => g.round >= R && g.round <= upto)
      .map(g => `${g.round}|${g.certTimestamp}|${g.txIds.join(",")}`));
    for (let k = 1; k < groups.length; k++) {
      if (JSON.stringify(groups[k]) !== JSON.stringify(groups[0])) {
        const at = groups[0].findIndex((g, j) => g !== groups[k][j]);
        fail("groups", { node: groupNodes[k], at, ref: groups[0][at], got: groups[k][at] });
      }
    }
    info.groups = groups[0].length;
    const pre = groupNodes.map(i => cluster.nodes[i].committedGroups.filter(g => g.round < R).map(g => `${g.round}|${g.txIds.join(",")}`).join(";"));
    info.pre_activation_groups_equal = new Set(pre).size === 1;
    // The old rule (main's) had already committed different groups on different nodes
    // before the activation: whatever differs after it is inherited, not the new rule's.
    if (!info.pre_activation_groups_equal) info.inherited = "the old rule committed different groups before the activation";
    if (snapshotted) {
      const sn = cluster.nodes[snapshotted.node];
      const ref = cluster.nodes[0].committedGroups.filter(g => g.round > snapshotted.boundary && g.round <= upto).map(g => `${g.round}|${g.txIds.join(",")}`);
      const got = sn.committedGroups.filter(g => g.round <= upto).map(g => `${g.round}|${g.txIds.join(",")}`);
      if (JSON.stringify(ref) !== JSON.stringify(got)) fail("groups", { node: snapshotted.node, after: "snapshot", ref: ref.slice(0, 3), got: got.slice(0, 3) });
    }

    // ── state ──
    const roots = H.map(n => n.dag.stateRoot());
    if (new Set(roots).size !== 1) fail("state", roots.map(r => String(r).slice(0, 12)));

    // ── certs ──
    const honestIds = new Set(honest.map(i => cluster.all[i].nodeId));
    let refusedHonest = 0;
    for (const n of H) refusedHonest += n.narwhal.stats().metrics.certs_rejected_parents || 0;
    info.certs_refused = refusedHonest;
    if (!name.startsWith("byz_") && refusedHonest > 0) fail("certs", `${refusedHonest} certificates refused for parents`);
    // Every honest certificate that some certificate builds on (a parent of
    // a stored certificate) is stored on every honest node. A certificate
    // nobody references never enters any history; it is only counted.
    const topRound = Math.min(...H.map(n => n.dag.getLatestRound())) - 3;
    const sets = H.map(n => {
      const m = new Map();
      for (const c of n.dag.iterateCertsByRoundRange(1, topRound)) m.set(c.hash, c);
      return m;
    });
    const referenced = new Set();
    for (const m of sets) for (const c of m.values()) for (const h of c.parent_hashes || []) referenced.add(h);
    const union = new Map();
    for (const m of sets) for (const [h, c] of m) if (honestIds.has(c.author_node_id)) union.set(h, c);
    let unreferencedMissing = 0;
    for (let k = 0; k < H.length; k++) {
      const floor = snapshotted && honest[k] === snapshotted.node ? snapshotted.boundary - (CONSENSUS.GC_DEPTH || 500) : 0;
      // From the round before the activation on (the rule's scope; before it, main's rule).
      const missing = [...union.values()].filter(c => c.round > floor && c.round >= R - 1 && !sets[k].has(c.hash));
      const bad = missing.filter(c => referenced.has(c.hash));
      unreferencedMissing += missing.length - bad.length;
      if (bad.length > 0) fail("certs", { node: honest[k], missing_referenced: bad.length, first: { round: bad[0].round, author: bad[0].author_node_id.slice(-4) } });
    }
    info.honest_certs_unreferenced_missing = unreferencedMissing;
    // Honest certificates no stored certificate names (left out of every
    // later parent set; their records commit only through the sealed requeue).
    {
      const refAll = new Set();
      for (const c of sets[0].values()) for (const h of c.parent_hashes || []) refAll.add(h);
      let orphaned = 0, total = 0;
      for (const c of sets[0].values()) {
        if (c.round < R || !honestIds.has(c.author_node_id)) continue;
        total++;
        if (!refAll.has(c.hash)) orphaned++;
      }
      info.honest_certs = total;
      info.honest_certs_orphaned = orphaned;
    }

    // ── txs ──
    let lost = 0;
    for (const s of submitted) {
      if (excluded.has(s.node)) { exclusions.push({ id: s.id, why: "submitted to a crashed or Byzantine node" }); continue; }
      const landed = H.every(n => n.dag.getTx(s.id)) || cluster.commitHandlerRejections.has(s.id);
      if (!landed && inFlightAtStop.has(s.id) && !H.some(n => n.dag.getTx(s.id))) {
        const w = inFlightAtStop.get(s.id);
        exclusions.push({ id: s.id, why: w.startsWith("install")
          ? "in the node's own batch or undelivered certificate when the test replaced its process for the snapshot install (a real install keeps the running process)"
          : w.endsWith("-sealed")
            ? "only in a certificate the node sealed but no peer received before its process stopped (narwhal restart path, unchanged by this change)"
            : "in the node's own uncertified batch when its process stopped (the mempool drops batched records; unchanged by this change)" });
        continue;
      }
      if (!landed) {
        lost++;
        if (lost <= 3) fail("txs", { id: s.id.slice(0, 12), node: s.node, round: s.round, on: H.map(n => !!n.dag.getTx(s.id)) });
      }
    }
    info.txs_submitted = submitted.length;
    info.txs_lost = lost;
    info.txs_rejected = submitted.filter(s => cluster.commitHandlerRejections.has(s.id)).length;
    info.txs_committed = submitted.filter(s => H.every(n => n.dag.getTx(s.id))).length;
    // Records for one node share a chain head, so most are refused under
    // heavy load; a run must still commit a healthy number.
    if (info.txs_committed < Math.min(submitted.length / 10, 150)) fail("txs", `only ${info.txs_committed} of ${submitted.length} records committed`);
    info.txs_excluded = exclusions.length;
    if (lost > 3) fail("txs", `${lost} records lost in all`);

    // ── live ──
    const newest = Math.max(...H.map(n => n.narwhal.currentRound()));
    for (let k = 0; k < H.length; k++) {
      const lc = H[k].bullshark.lastCommittedRound();
      if (lc < newest - 12) fail("live", `node ${honest[k]} committed to round ${lc}, newest round ${newest}`);
    }
    // Longest stretch of rounds (past the activation) with no new anchor applied anywhere.
    let stall = 0, lastRound = null;
    for (let k = 1; k < progress.length; k++) {
      if (progress[k].round < R + 4) continue;
      if (progress[k].committed > progress[k - 1].committed || lastRound === null) lastRound = progress[k].round;
      stall = Math.max(stall, progress[k].round - lastRound);
    }
    info.max_stall_rounds = stall;
    info.newest_round = newest;
    const stallLimit = name === "suppress" ? (o.suppressRounds || 70) + 20 : rotStall ? SS.lateTo - SS.lateFrom + 20 : 40;
    if (stall > stallLimit) fail("live", `no new anchor for ${stall} rounds`);

    // ── rotation ──
    if (rotation) {
      const rows = H.map(n => [1, 2].map(k => { const r = n.dag.getCommitteeRotation(k); return r ? `${k}@${r.effective_round}` : `${k}-`; }).join(","));
      info.rotations = rows[0];
      if (new Set(rows).size !== 1) fail("rotation", rows);
      if (!rows[0].includes(`1@${RS.firstEff}`)) fail("rotation", `first rotation not in force: ${rows[0]}`);
      if (!rows[0].includes(`2@${RS.secondEff}`)) fail("rotation", `second rotation not in force: ${rows[0]}`);
      info.held_refused = cluster.commitHandlerRejections.has(rot.held.tx_id);
      if (!info.held_refused) fail("rotation", "the rotation taking effect in the hold was not refused");
      info.too_close_refused = cluster.commitHandlerRejections.has(rot.tooClose.tx_id);
      if (!info.too_close_refused) fail("rotation", "the too-close rotation was not refused");
      const comm = H.map(n => [RS.firstEff - 1, RS.firstEff, RS.secondEff].map(r => n.getCommittee(r).map(x => x.slice(-2)).join("")).join("/"));
      info.committees = comm[0];
      if (new Set(comm).size !== 1) fail("rotation", comm);
    }

    if (rotStall) {
      const rows = H.map(n => { const r = n.dag.getCommitteeRotation(1); return r ? `1@${r.effective_round}` : "1-"; });
      info.rotations = rows[0];
      if (new Set(rows).size !== 1) fail("rotation", rows);
      if (rows[0] !== `1@${SS.againEff}`) fail("rotation", `the change proposed again is not in force: ${rows[0]}`);
      info.voided = H.map(n => n.bullshark.stats().metrics.det_rotations_voided);
      if (H.some(n => !n.dag.getTxRejection(rot.stalled.tx_id))) fail("rotation", "the stalled change was not refused on every node");
      if (info.voided.some(v => v !== 1)) fail("rotation", `refused by the commit rule (once per node): ${info.voided}`);
      const comm = H.map(n => [SS.eff - 1, SS.eff, SS.againEff].map(r => n.getCommittee(r).map(x => x.slice(-2)).join("")).join("/"));
      info.committees = comm[0];
      if (new Set(comm).size !== 1) fail("rotation", comm);
      const [, atEff, atAgain] = comm[0].split("/");
      if (atEff !== comm[0].split("/")[0] || atAgain === atEff) fail("rotation", `committees ${comm[0]}`);
    }

    // ── equivocation ──
    if (byz) {
      info.byz = { ...byz, honest_double_acks: byz.honest_double_acks.length };
      if (byz.honest_double_acks.length > 0) fail("equivocation", { honest_double_acks: byz.honest_double_acks.slice(0, 3) });
      if (byz.conflicting_batches === 0) fail("equivocation", "the adversary never sent conflicting batches");
    }

    info.exclusions = [...new Set(exclusions.map(e => e.why))];
    return { name, seed, nodeCount: N, ok: failures.length === 0, failures, info, cluster: o.keep ? cluster : undefined };
  } finally {
    if (!o.keep) cluster.stop();
    if (dbDir && !o.keep) { try { fs.rmSync(dbDir, { recursive: true, force: true }); } catch { /* best effort */ } }
  }
}

module.exports = { runScenario, SCENARIOS, EXTRA_SCENARIOS, rng, ENV };
