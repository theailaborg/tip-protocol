/**
 * @file tests/helpers/det-switch.js
 * @description The move of a network that already runs the deterministic
 * commit rule without parent-bound batches (an older release, OLD_REPO, with
 * the activation round R* long past) to this release, on the in-process
 * cluster (real narwhal, bullshark and commit handler of each release, SQLite
 * stores reopened by the new release as a process restart does).
 *
 * Every node runs the old release from the start, with R* in force for many
 * waves under load. TIP_DETERMINISTIC_COMMIT_BINDING_ROUND (R_b) is set to a
 * round the switch finishes before (the old release does not read it). The
 * switch then replaces each node's process by this release, as on servers,
 * and the network runs on for many waves past R_b.
 *
 * Variants (the node faults happen to is the last one):
 *   rolling      one node at a time, each down a few rounds, back by the
 *                certificate tail and the back-fill
 *   together     every node stops and starts again on the new release at once
 *   late         one node stays on the old release until 30 rounds past R_b
 *                (it stalls at R_b), then moves and catches up
 *   sync         one node cut off before the switch, moved 30 rounds past R_b
 *                while cut off, back by a catch-up pull from before the switch
 *   sync_pre     the same, back before R_b
 *   snapshot     one node cut off before the switch, back past R_b by a
 *                snapshot install, then every certificate ever sent
 *                (from round 1, made by the old release) replayed to it
 *   snapshot_pre the same, back before R_b (a snapshot boundary between R* and R_b)
 *   far          rolling, every link of one node a round slow throughout
 *   restart_all  rolling, then every node restarts at once at R_b - 2 and R_b + 20
 *   heavy        rolling with 25 records a round (traffic through the switch)
 *   rollback     rolling, but node 0 goes back to the old release before R_b
 *                and then forward again
 *
 * A run passes when every node ends with the same anchors (wave, hash,
 * index, time), the same commit rows from R* on, the same committed groups
 * and the same state root; every commit row's index is the wave before the
 * binding wave and wave + 1 from it; the commit rows each node held before
 * the switch are unchanged at the end; every certificate below R_b carries
 * the unbound batch hash and every one from R_b the bound one; no honest
 * certificate is refused or missing; no record is lost; and the commit never
 * stops for more than the limit while a quorum runs.
 *
 * Tests using it mock shared/crypto with tests/helpers/fast-crypto.js (both
 * trees).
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

const { shake256, computeTxId, signTransaction } = require(path.join(SHARED, "crypto"));
const { TX_TYPES } = require(path.join(SHARED, "constants"));
const { nowMs } = require(path.join(SHARED, "time"));
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { historyDigest } = require(path.join(SRC, "consensus", "history-digest"));
const { batchHashOf, certHashOf } = require(path.join(SRC, "consensus", "certificate"));
const { parentQuorumRefusal } = require(path.join(SRC, "consensus", "parent-quorum"));
const { createInProcessCluster, THIS_TREE } = require(path.join(__dirname, "cluster"));
const { fastKeypair } = require(path.join(__dirname, "fast-crypto"));
const { rng } = require(path.join(__dirname, "det-scenarios"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const BIND = "TIP_DETERMINISTIC_COMMIT_BINDING_ROUND";
const START_MS = Date.UTC(2026, 11, 21, 12, 0, 0);
const VARIANTS = [
  "rolling", "together", "late", "sync", "sync_pre", "snapshot", "snapshot_pre",
  "far", "restart_all", "heavy", "rollback",
];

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

/**
 * @param {string} name   one of VARIANTS
 * @param {Object} o
 * @param {number} o.seed
 * @param {number} [o.nodeCount=3]
 * @param {Object} o.oldMods   the old release's module set (cluster.loadTree)
 * @param {Object} [o.newMods] this release's (null: this tree)
 * @param {boolean} [o.noBinding] leave the binding round unset (it must then fail)
 * @param {string} [o.indexCheckFromWave] "binding": check the index rule from
 *   the binding wave only (a run that crosses R* on this release: before R_b the index is the
 *   wave unless the old rule's counter already reached it, see
 *   deterministic-commit.js)
 * @returns {Promise<Object>} { name, seed, nodeCount, ok, failures, info }
 */
async function runSwitch(name, o = {}) {
  if (!VARIANTS.includes(name)) throw new Error(`unknown variant ${name}`);
  const seed = o.seed || 1;
  const N = o.nodeCount || 3;
  const oldMods = o.oldMods;
  if (!oldMods) throw new Error("runSwitch needs oldMods");
  const newMods = o.newMods || null;
  const R = 21;                                   // R*, long past at the switch
  const S = o.switchAt || 101;                    // the switch starts (40 waves under the old rule)
  const GAP = 8;                                  // rounds between two nodes' moves
  const DOWN_TICKS = 8;                           // ticks a node is down for its move
  let RB = S + N * GAP + 24;                      // binding round, after the switch
  if (RB % 2 === 0) RB += 1;
  const past = o.past || 120;
  const rounds = RB + past;
  const rand = rng(seed * 7919 + N * 104729 + VARIANTS.indexOf(name) * 1299709 + 17);
  const failures = [];
  const info = { R, S, RB };
  _endpointSeq = 0;
  const fail = (what, detail) => failures.push(detail === undefined ? what : `${what}: ${typeof detail === "string" ? detail : JSON.stringify(detail)}`);

  process.env[ENV] = String(R);
  // o.noBinding (sensitivity): no binding round, so R_b = R* on the new release.
  if (o.noBinding) delete process.env[BIND]; else process.env[BIND] = String(RB);
  const dbDir = fs.mkdtempSync(path.join(os.tmpdir(), "det-switch-"));
  const cluster = createInProcessCluster({
    nodeCount: N, committee: "static", dbDir,
    modsFor: () => oldMods,
    startMs: o.startMs || START_MS,
    backfill: true,
    hexIds: true,
    keyFor: (i) => fastKeypair(`switch|${name}|${seed}|${N}|${i}`),
    admitCert: (c, node) => parentQuorumRefusal(c, { getCertificate: (h) => node.dag.getCertificate(h), committeeAt: node.getCommittee }),
  });
  const isNew = (i) => cluster.nodes[i].mods !== oldMods;

  const VICTIM = N - 1;
  const down = new Set();
  const stalled = new Set();                      // an old node past R_b (expected to stop)
  const submitted = [];
  const exclusions = [];
  const inFlightAtStop = new Map();
  const progress = [];
  const applied = Array.from({ length: N }, () => new Map());   // wave -> "anchor|index|time"
  const metricSums = Array.from({ length: N }, () => ({ certs_rejected_parents: 0, batches_rejected_parents: 0, equivocation_refused: 0 }));
  let snapshotted = null;
  let preRows = null;                             // rows each node held before the switch

  const sampleApplied = () => {
    for (let i = 0; i < N; i++) {
      for (const a of cluster.nodes[i].bullshark.detAppliedAnchors()) {
        const v = `${a.anchor}|${a.index}|${a.time}`;
        const prev = applied[i].get(a.wave);
        if (prev && prev !== v) fail("anchors", { node: i, wave: a.wave, first: prev, again: v });
        applied[i].set(a.wave, v);
      }
    }
  };
  // Metrics live in the process: summed before each process is replaced.
  const bankMetrics = (i) => {
    const m = cluster.nodes[i].narwhal.stats().metrics || {};
    if (!isNew(i)) return;                         // the old release has none of these
    for (const k of Object.keys(metricSums[i])) metricSums[i][k] += Number(m[k] || 0);
  };
  const noteStop = (i, why = "restart") => {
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
  // Replace node i's process by release `mods` on the same database.
  const move = (i, mods, why = "switch") => {
    sampleApplied();
    bankMetrics(i);
    noteStop(i, why);
    cluster.restartNode(i, mods);
  };
  const NEW = () => newMods || THIS_TREE;
  const fired = new Set();
  let cur = 0;
  const at = (key, round) => { if (fired.has(key) || cur < round) return false; fired.add(key); return true; };
  const liveIdx = () => [...Array(N).keys()].filter(i => !down.has(i) && !stalled.has(i));
  const sample = () => {
    const live = liveIdx();
    if (live.length === 0) return;
    cur = Math.max(cur, ...live.map(i => cluster.nodes[i].narwhal.currentRound()));
    progress.push({ round: cur, committed: Math.max(...live.map(i => cluster.nodes[i].bullshark.lastCommittedRound())) });
    sampleApplied();
  };
  const maxTicks = rounds * 4 + 400;

  // Who moves when (rolling order 0 .. N - 1; the victim last or on its own).
  const rollers = [...Array(N).keys()].filter(i => !(["late", "sync", "sync_pre", "snapshot", "snapshot_pre"].includes(name) && i === VICTIM));
  const moveAt = new Map(rollers.map((i, k) => [i, S + k * GAP]));
  const cutFrom = S - 20;
  const victimBack = name.endsWith("_pre") ? RB - 10 : RB + 30;
  const perRound = name === "heavy" ? 25 : 2;

  // The old release halts at R* on some message orders (it leaves R* - 1 on
  // leftover certificates, then waits at R* for parents nobody makes). The
  // network being moved crossed R* long ago, so the run keeps the links calm
  // around R* (no jitter, no slow links) and its faults start after it.
  const CALM_TO = R + 6;
  const calm = () => cur < CALM_TO;
  let farSet = false;
  const jitterSalt = `${seed}|${N}|${name}`;
  cluster.setJitter((a, b, t, n) => {
    if (a === b || calm()) return 0;
    const x = parseInt(shake256(`${jitterSalt}|${a}|${b}|${t}|${n}`).slice(0, 8), 16) / 0x100000000;
    return x < 0.2 ? 1 : 0;
  });

  const certsSnapshot = () => cluster.nodes.map(n => n.dag.getCommitsInRoundRange(R, Number.MAX_SAFE_INTEGER, 100000)
    .map(c => `${c.round}|${c.consensus_index}|${c.anchor_cert_hash}|${c.leader_node_id}|${c.state_merkle_root}|${c.txs_merkle_root}|${c.cert_timestamp}`));

  try {
    let togetherTick = null;
    const downTick = new Map();
    for (let t = 1; cur < rounds && t <= maxTicks; t++) {
      if (name === "far" && !farSet && !calm()) {
        farSet = true;
        for (let i = 0; i < N; i++) if (i !== VICTIM) { cluster.setDelay(VICTIM, i, 1); cluster.setDelay(i, VICTIM, 1); }
      }
      if (t % 7 === 0 && !calm()) {
        for (let k = 0; k < 3; k++) {
          const a = Math.floor(rand() * N), b = Math.floor(rand() * N);
          if (a === b || (name === "far" && (a === VICTIM || b === VICTIM))) continue;
          cluster.setDelay(a, b, Math.floor(rand() * 2));
        }
      }

      // The stored history before the switch (taken once, just before it starts).
      if (!preRows && cur >= Math.min(S, cutFrom) - 1) {
        sampleApplied();
        preRows = { round: Math.min(...cluster.nodes.map(n => n.bullshark.lastCommittedRound())), rows: certsSnapshot() };
        info.pre_switch_waves = Math.min(...applied.map(m => (m.size ? Math.max(...m.keys()) : 0))) - (R - 1) / 2;
      }

      // Victim cut off before the switch.
      if (["sync", "sync_pre", "snapshot", "snapshot_pre"].includes(name) && at("cut", cutFrom)) { cluster.partition(VICTIM); down.add(VICTIM); }

      if (name === "together") {
        if (at("stop", S)) { for (let i = 0; i < N; i++) { cluster.partition(i); down.add(i); } togetherTick = t; }
        if (togetherTick !== null && t === togetherTick + 3) {
          // Planned stop of a few ticks: every process replaced by the new release, then back.
          for (let i = 0; i < N; i++) move(i, NEW());
          for (let i = 0; i < N; i++) { cluster.heal(i); down.delete(i); }
          togetherTick = -1;
        }
      } else {
        for (const [i, r] of moveAt) {
          if (at(`down${i}`, r)) { cluster.partition(i); down.add(i); downTick.set(i, t); }
          if (downTick.get(i) === t - DOWN_TICKS) {
            // Back on the new release; while it was down a 3-node network with
            // another node away stops (a planned stop) and resumes here.
            move(i, NEW());
            cluster.heal(i); down.delete(i);
            await cluster.feedCertTail(i);
          }
        }
      }
      if (name === "rollback") {
        const last = S + (N - 1) * GAP + 4;
        if (at("back-old", last + 4)) { move(0, oldMods, "rollback"); await cluster.feedCertTail(0); }
        if (at("back-new", last + 12)) { move(0, NEW(), "rollback"); await cluster.feedCertTail(0); }
      }
      if (name === "late") {
        if (at("stall", RB)) stalled.add(VICTIM);
        if (at("late-move", RB + 30)) {
          move(VICTIM, NEW(), "late");
          stalled.delete(VICTIM);
          await cluster.feedCertTail(VICTIM);
        }
      }
      if ((name === "sync" || name === "sync_pre") && at("back", victimBack)) {
        move(VICTIM, NEW(), "cut");
        cluster.heal(VICTIM);
        const admit = (c, node) => parentQuorumRefusal(c, { getCertificate: (h) => node.dag.getCertificate(h), committeeAt: node.getCommittee });
        info.sync = cluster.syncPull(VICTIM, 0, { fromRound: Math.max(1, cutFrom - 5), admitCert: admit });
        down.delete(VICTIM);
      }
      if ((name === "snapshot" || name === "snapshot_pre") && at("back", victimBack)) {
        sampleApplied();
        bankMetrics(VICTIM);
        noteStop(VICTIM, "install");
        cluster.heal(VICTIM);
        const r = cluster.snapshotInstall(VICTIM, 0, NEW());
        snapshotted = { node: VICTIM, boundary: r.boundary };
        info.snapshot = { boundary: r.boundary, index: r.index };
        await cluster.feedCertTail(VICTIM);
        r.node.narwhal.exitSyncMode(Math.max(...cluster.nodes.map(n => n.narwhal.currentRound())));
        down.delete(VICTIM);
      }
      if (name === "restart_all" && (at("all1", RB - 2) || at("all2", RB + 20))) {
        for (let i = 0; i < N; i++) move(i, NEW(), "restart");
      }

      const live = liveIdx();
      for (let k = 0; k < perRound && live.length > 0; k++) {
        const i = live[Math.floor(rand() * live.length)];
        const tx = rand() < 0.75 ? endpointTx(cluster, i) : null;
        submitted.push({ id: cluster.nodes[i].submitTx(tx), node: i, round: cur });
      }
      await cluster.tickRound();
      sample();
      if (process.env.SWITCH_DEBUG && t % 10 === 0) console.log(`t=${t} cur=${cur} rounds=${cluster.nodes.map(n => n.narwhal.currentRound())} committed=${cluster.nodes.map(n => n.bullshark.lastCommittedRound())} new=${cluster.nodes.map((n, i) => isNew(i) ? 1 : 0).join("")}`);
    }
    info.ticks = progress.length;

    for (let a = 0; a < N; a++) for (let b = 0; b < N; b++) if (a !== b) cluster.setDelay(a, b, 0);
    cluster.setJitter(null);
    for (let t = 0; t < (o.settle || 80); t++) { await cluster.tickRound(); sample(); }
    for (let t = 0; t < 40 && new Set(cluster.nodes.map(n => n.bullshark.lastCommittedRound())).size > 1; t++) {
      await cluster.tickRound(); sample();
    }
    sampleApplied();
    for (let i = 0; i < N; i++) bankMetrics(i);

    const H = cluster.nodes;
    if (H.some((n, i) => !isNew(i))) fail("switch", "a node still runs the old release");

    // ── anchors ──
    const W = (R - 1) / 2, WB = (RB - 1) / 2;
    const lastWave = Math.min(...applied.map(m => (m.size ? Math.max(...m.keys()) : -1)));
    info.last_wave = lastWave;
    info.waves_past_binding = lastWave - WB;
    if (lastWave < WB + Math.floor(past / 3)) fail("live", `only ${lastWave - WB} waves applied past the binding round`);
    let anchorsCompared = 0;
    for (let w = W; w <= lastWave; w++) {
      const vals = new Set();
      for (let i = 0; i < N; i++) if (applied[i].has(w)) vals.add(applied[i].get(w));
      if (vals.size > 1) { fail("anchors", { wave: w, values: [...vals].map(v => v.slice(0, 20)) }); break; }
      if (vals.size === 1) anchorsCompared++;
    }
    // Every node saw every wave the reference applied (a snapshot node from its boundary).
    for (let i = 0; i < N; i++) {
      const from = snapshotted && snapshotted.node === i ? Math.floor(snapshotted.boundary / 2) + 1 : W;
      for (let w = from; w <= lastWave; w++) {
        if (applied[0].has(w) !== applied[i].has(w) && w >= from) {
          // A wave applied while the sampler could not see it (more than KEPT in one tick) shows in the rows instead.
          if (!applied[0].has(w) || !applied[i].has(w)) { info.unsampled_waves = (info.unsampled_waves || 0) + 1; }
        }
      }
    }
    info.anchors_compared = anchorsCompared;
    info.anchors_before_binding = [...applied[0].keys()].filter(w => w >= W && w < WB).length;

    // ── rows ──
    const upto = Math.min(...H.map(n => n.bullshark.lastCommittedRound()));
    const digests = H.map(n => historyDigest(n.dag, R, upto));
    if (new Set(digests.map(d => d.digest)).size !== 1) {
      const rowsOf = (n) => n.dag.getCommitsInRoundRange(R, upto, 100000).map(c => `${c.round}|${c.consensus_index}|${c.anchor_cert_hash}|${c.state_merkle_root}`);
      const ref = rowsOf(H[0]);
      for (let k = 1; k < N; k++) {
        const got = rowsOf(H[k]);
        const j = ref.findIndex((x, m) => x !== got[m]);
        if (j >= 0 || got.length !== ref.length) fail("rows", { node: k, at: j, ref: ref[j] || null, got: got[j] || null, lengths: [ref.length, got.length] });
      }
      if (failures.every(f => !f.startsWith("rows"))) fail("rows", digests.map(d => d.digest.slice(0, 12)));
    }
    info.commit_rows = digests[0].count;
    // Index: the wave before the binding wave, wave + 1 from it.
    let badIndex = 0, rowsBefore = 0, rowsAfter = 0;
    for (const c of H[0].dag.getCommitsInRoundRange(R, upto, 100000)) {
      const w = (Number(c.round) - 2) / 2;
      if (w < W) continue;
      const want = w < WB ? w : w + 1;
      if (Number(c.consensus_index) !== want && w >= (o.indexCheckFromWave === "binding" ? WB : 0)) badIndex++;
      if (w < WB) rowsBefore++; else rowsAfter++;
    }
    info.rows_before_binding = rowsBefore;
    info.rows_after_binding = rowsAfter;
    if (badIndex > 0) fail("index", `${badIndex} commit rows with an index other than the wave (before R_b) or wave + 1 (from R_b)`);
    if (rowsBefore === 0 || rowsAfter === 0) fail("rows", `rows before / after the binding round: ${rowsBefore} / ${rowsAfter}`);
    // The history stored before the switch is unchanged on every node.
    if (preRows) {
      const now = certsSnapshot();
      const ref = preRows.rows[0].filter(x => Number(x.split("|")[0]) <= preRows.round);
      info.pre_switch_rows = ref.length;
      for (let i = 0; i < N; i++) {
        const before = preRows.rows[i].filter(x => Number(x.split("|")[0]) <= preRows.round);
        const after = now[i].filter(x => Number(x.split("|")[0]) <= preRows.round);
        if (JSON.stringify(after) !== JSON.stringify(ref)) fail("history", { node: i, before: before.length, after: after.length, ref: ref.length });
        else if (!(snapshotted && snapshotted.node === i) && JSON.stringify(before) !== JSON.stringify(ref)) fail("history", { node: i, before_differs: true });
      }
    }

    // ── groups ──
    const groupNodes = [...Array(N).keys()].filter(i => !snapshotted || snapshotted.node !== i);
    const groups = groupNodes.map(i => cluster.nodes[i].committedGroups.filter(g => g.round >= R && g.round <= upto)
      .map(g => `${g.round}|${g.certTimestamp}|${g.txIds.join(",")}`));
    for (let k = 1; k < groups.length; k++) {
      if (JSON.stringify(groups[k]) !== JSON.stringify(groups[0])) {
        const j = groups[0].findIndex((g, m) => g !== groups[k][m]);
        fail("groups", { node: groupNodes[k], at: j, ref: (groups[0][j] || "").slice(0, 60), got: (groups[k][j] || "").slice(0, 60) });
      }
    }
    info.groups = groups[0].length;
    if (snapshotted) {
      const sn = cluster.nodes[snapshotted.node];
      const ref = cluster.nodes[0].committedGroups.filter(g => g.round > snapshotted.boundary && g.round <= upto).map(g => `${g.round}|${g.txIds.join(",")}`);
      const got = sn.committedGroups.filter(g => g.round <= upto).map(g => `${g.round}|${g.txIds.join(",")}`);
      if (JSON.stringify(ref) !== JSON.stringify(got)) fail("groups", { node: snapshotted.node, after: "snapshot", ref: ref.slice(0, 2), got: got.slice(0, 2) });
    }

    // ── state ──
    const roots = H.map(n => n.dag.stateRoot());
    if (new Set(roots).size !== 1) fail("state", roots.map(r => String(r).slice(0, 12)));

    // ── certificates: the hash rule by round, none refused, none missing ──
    let unboundOk = 0, boundOk = 0, wrongHash = 0, staleSeals = 0, staleSealsBound = 0;
    const top = Math.min(...H.map(n => n.dag.getLatestRound())) - 3;
    const sets = H.map(n => { const m = new Map(); for (const c of n.dag.iterateCertsByRoundRange(1, top)) m.set(c.hash, c); return m; });
    for (const c of sets[0].values()) {
      const bound = c.round >= RB;
      // Unbound: main's hash over the batch's own round and author (a late ack
      // could seal the previous round's batch under the next round before R_b).
      const h = bound
        ? batchHashOf(c.round, c.author_node_id, c.batch.txs, c.parent_hashes, true, c.timestamp)
        : batchHashOf(c.batch.round, c.batch.author_node_id, c.batch.txs, null, false);
      if (c.batch.round !== c.round) { if (bound) staleSealsBound++; else staleSeals++; }
      if (h !== c.batch.hash) { wrongHash++; if (process.env.SWITCH_DEBUG) console.log(`WRONG ${c.round} ${c.author_node_id.slice(-3)} RB=${RB} bound=${bound}`); }
      else if (bound) boundOk++; else unboundOk++;
      if (c.batch && ("parent_hashes" in c.batch || "created_at" in c.batch)) wrongHash++;
      if (bound && c.hash !== certHashOf(c.round, c.author_node_id, c.batch.hash)) wrongHash++;
    }
    info.stale_seals_before_binding = staleSeals;
    if (staleSealsBound > 0) fail("certs", `${staleSealsBound} certificates from R_b seal another round's batch`);
    info.certs_unbound = unboundOk;
    info.certs_bound = boundOk;
    if (wrongHash > 0) fail("certs", `${wrongHash} certificates whose batch hash is not the one their round calls for`);
    const refused = metricSums.reduce((a, m) => a + m.certs_rejected_parents + m.batches_rejected_parents, 0);
    info.refused = refused;
    // A restarted node's second batch for its round, refused by peers that hold
    // its first (as on every release before R_b); counted, not a failure.
    info.second_batches_refused = metricSums.reduce((a, m) => a + m.equivocation_refused, 0);
    if (refused > 0) fail("certs", { refused: metricSums });
    const referenced = new Set();
    for (const m of sets) for (const c of m.values()) for (const h of c.parent_hashes || []) referenced.add(h);
    const union = new Map();
    for (const m of sets) for (const [h, c] of m) union.set(h, c);
    for (let k = 0; k < N; k++) {
      const floor = snapshotted && k === snapshotted.node ? snapshotted.boundary - (CONSENSUS.GC_DEPTH || 500) : 0;
      const missing = [...union.values()].filter(c => c.round > floor && c.round >= R - 1 && !sets[k].has(c.hash) && referenced.has(c.hash));
      if (missing.length > 0) fail("certs", { node: k, missing_referenced: missing.length, first: { round: missing[0].round, author: missing[0].author_node_id.slice(-4) } });
    }

    // ── records ──
    let lost = 0;
    for (const s of submitted) {
      const landed = H.every(n => n.dag.getTx(s.id)) || cluster.commitHandlerRejections.has(s.id);
      if (!landed && inFlightAtStop.has(s.id) && !H.some(n => n.dag.getTx(s.id))) {
        exclusions.push({ id: s.id, why: inFlightAtStop.get(s.id) });
        continue;
      }
      if (!landed) {
        lost++;
        if (lost <= 3) fail("txs", { id: s.id.slice(0, 12), node: s.node, round: s.round, on: H.map(n => !!n.dag.getTx(s.id)) });
      }
    }
    info.txs_submitted = submitted.length;
    info.txs_lost = lost;
    info.txs_committed = submitted.filter(s => H.every(n => n.dag.getTx(s.id))).length;
    info.txs_rejected = submitted.filter(s => cluster.commitHandlerRejections.has(s.id)).length;
    info.txs_excluded = exclusions.length;
    info.exclusions = [...new Set(exclusions.map(e => e.why))];
    if (info.txs_committed < Math.min(submitted.length / 10, 150)) fail("txs", `only ${info.txs_committed} of ${submitted.length} records committed`);

    // ── live ──
    const newest = Math.max(...H.map(n => n.narwhal.currentRound()));
    for (let k = 0; k < N; k++) {
      const lc = H[k].bullshark.lastCommittedRound();
      if (lc < newest - 12) fail("live", `node ${k} committed to round ${lc}, newest round ${newest}`);
    }
    let stall = 0, lastRound = null;
    for (let k = 1; k < progress.length; k++) {
      if (progress[k].round < R + 4) continue;
      if (progress[k].committed > progress[k - 1].committed || lastRound === null) lastRound = progress[k].round;
      stall = Math.max(stall, progress[k].round - lastRound);
    }
    info.max_stall_rounds = stall;
    info.newest_round = newest;
    if (stall > 40) fail("live", `no new anchor for ${stall} rounds`);

    return { name, seed, nodeCount: N, ok: failures.length === 0, failures, info };
  } finally {
    cluster.stop();
    try { fs.rmSync(dbDir, { recursive: true, force: true }); } catch { /* best effort */ }
  }
}

module.exports = { runSwitch, VARIANTS, ENV, BIND };
