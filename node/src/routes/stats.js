/**
 * @file @tip-protocol/node/src/routes/stats.js
 * @description Observability endpoints — detailed node/consensus stats for
 *              dashboards and operators.
 *
 * Split from /health (which stays minimal for load-balancer liveness probes)
 * so that hitting these richer endpoints doesn't compete with high-frequency
 * health checks. Counters populated by narwhal/bullshark's internal _metrics
 * object accumulate for the lifetime of the process; callers can compute
 * rates by snapshotting two consecutive responses.
 *
 * Endpoints:
 *   GET /v1/stats             — full snapshot (node + network + consensus)
 *   GET /v1/stats/consensus   — consensus subset only (narwhal + bullshark)
 *   GET /v1/sync-status       — §28 anti-entropy cluster sync view
 *   GET /v1/debug/committee   — committee derivation reasoning at a given round
 *                               (cross-node diffable; flushes the gossip-lag /
 *                                snapshot-asymmetry classes of bug)
 *
 * For Prometheus-compatible /metrics see issue #29.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const express = require("express");
const { asyncHandler } = require("../middleware/error-handler");
const { computeQuorum } = require("../consensus/certificate");
const { historyDigest } = require("../consensus/history-digest");
const { nowIso } = require("../../../shared/time");
const { isOperator, operatorOnly, shared } = require("../middleware/operator-view");

const SYNC_VIEW_MS = 1000;

function createRouter({ dag, config, consensus, network, statsService }) {
  const router = express.Router();

  const operator = operatorOnly(config);

  router.get("/stats", (req, res) => {
    const s = statsService.nodeSnapshot();
    if (isOperator(req, config)) return res.set("Cache-Control", "no-store").json(s);
    const { node_id, node_type, version } = s.node;
    return res.json({ node: { node_id, node_type, version }, dag: s.dag, timestamp: s.timestamp });
  });

  router.get("/stats/scoring", (_req, res) => {
    res.json(statsService.scoringSnapshot());
  });

  router.get("/stats/consensus", operator, (_req, res) => {
    const cons = consensus?.current;
    if (!cons) {
      res.status(503).json({ error: "Consensus not running", consensus: null });
      return;
    }
    res.json({
      node_id: config.nodeRegisteredId || config.nodeId,
      consensus: cons.stats(),
      timestamp: nowIso(),
    });
  });

  // Diagnostic: fingerprint of the committed history over a round range, so
  // every node can be compared (same anchors, indexes and roots). Bounded to
  // HISTORY_DIGEST_MAX_ROWS commit rows per call.
  //
  //   curl 'https://node.theailab.org/v1/debug/history-digest?from=1&to=50000'
  router.get("/debug/history-digest", operator, asyncHandler((req, res) => {
    const from = Number(req.query.from);
    const to = req.query.to === undefined ? Number.MAX_SAFE_INTEGER : Number(req.query.to);
    if (!Number.isSafeInteger(from) || from < 0 || !Number.isSafeInteger(to) || to < from) {
      throw { status: 400, error: "Query parameters 'from' and 'to' must be integers with 0 <= from <= to" };
    }
    if (typeof dag.getCommitsInRoundRange !== "function") throw { status: 503, error: "History digest not available on this store" };
    const latest = typeof dag.getLatestCommit === "function" ? dag.getLatestCommit() : null;
    res.json({
      node_id: config.nodeRegisteredId || config.nodeId,
      latest_commit_round: latest ? Number(latest.round) : 0,
      latest_consensus_index: latest ? Number(latest.consensus_index || 0) : 0,
      ...historyDigest(dag, from, to),
    });
  }));

  // Diagnostic: fingerprint of the read-only shadow commit rule's decisions
  // over a wave range, for comparing nodes. Every node that holds the same
  // certificates must return the same digest for a range all have decided.
  router.get("/debug/shadow-digest", operator, asyncHandler((req, res) => {
    const cons = consensus?.current;
    if (!cons || typeof cons.shadowDigest !== "function") throw { status: 503, error: "Consensus not running" };
    const from = Number(req.query.from_wave);
    const to = Number(req.query.to_wave);
    if (!Number.isSafeInteger(from) || from < 0 || !Number.isSafeInteger(to) || to < from) {
      throw { status: 400, error: "Query parameters 'from_wave' and 'to_wave' must be integers with 0 <= from_wave <= to_wave" };
    }
    const d = cons.shadowDigest(from, to);
    if (!d) throw { status: 503, error: "Shadow rule is switched off on this node" };
    const st = cons.stats();
    res.json({
      node_id: config.nodeRegisteredId || config.nodeId,
      shadow: st && st.bullshark ? st.bullshark.shadow : null,
      ...d,
    });
  }));

  // Diagnostic: full committee derivation reasoning at any round.
  // Surfaces inputs (registered set, producers in window with their
  // per-author earliest+last-in-window) and the derivation result. Two
  // nodes can hit this endpoint at the same round and diff the JSON to
  // spot exactly where their views diverged — gossip-lag asymmetry,
  // missing certs, registration mismatches, etc.
  //
  //   curl 'http://node1:4000/v1/debug/committee?round=300'
  //   curl 'http://node2:4000/v1/debug/committee?round=300'
  //   diff <(curl ...) <(curl ...)
  router.get("/debug/committee", operator, asyncHandler((req, res) => {
    const cons = consensus?.current;
    if (!cons) throw { status: 503, error: "Consensus not running" };

    const round = Number(req.query.round);
    if (!Number.isFinite(round) || round < 1) {
      throw { status: 400, error: "Query parameter 'round' must be a positive integer" };
    }

    // #75: under the rotation-period model, committee derivation is a
    // pure lookup against committee_history (no per-round span check).
    // This endpoint exposes (a) the committee in effect at the queried
    // round, (b) the rotation that put it there, (c) the participation
    // tally for the latest rotation in progress — useful for ops to
    // diff across nodes and verify deterministic agreement.
    const { CONSENSUS } = require("../../../shared/protocol-constants");
    const minPct = CONSENSUS.COMMITTEE_ROTATION_PARTICIPATION_PCT_OF_INTERVAL;
    const totalBuckets = CONSENSUS.EPOCH_PARTICIPATION_BUCKETS;
    // Full-day bar; the boundary computation scales it to the best-observed
    // presence of the finishing epoch (see computeNextRotationCommittee).
    const threshold = Math.ceil((totalBuckets * minPct) / 100);

    const registered = [];
    for (const n of dag.getAllNodes()) {
      if (n.status === "active" && !dag.isRevoked(n.node_id)) {
        registered.push(n.node_id);
      }
    }

    const rotationAtRound = (typeof dag.getCommitteeAtRound === "function")
      ? dag.getCommitteeAtRound(round) : null;
    const latestRotation = (typeof dag.getLatestRotation === "function")
      ? dag.getLatestRotation() : null;

    // Latest rotation's in-progress participation tally — what the next
    // boundary will use to compute the next committee.
    const latestRotationNumber = latestRotation ? latestRotation.rotation_number : -1;
    const inProgressRotation = latestRotationNumber + 1;
    const participation = (typeof dag.getRotationParticipation === "function")
      ? dag.getRotationParticipation(inProgressRotation) : [];

    const activeCommittee = rotationAtRound
      ? rotationAtRound.committee.map(m => m.node_id).filter(id => registered.includes(id)).sort()
      : registered.sort();

    res.json({
      node_id: config.nodeRegisteredId || config.nodeId,
      query: { round },
      rotation_model: {
        epoch_duration_ms: CONSENSUS.EPOCH_DURATION_MS,
        participation_buckets: totalBuckets,
        min_participation_pct: minPct,
        threshold,
      },
      active_at_round: rotationAtRound ? {
        rotation_number: rotationAtRound.rotation_number,
        effective_round: rotationAtRound.effective_round,
        committee: rotationAtRound.committee.map(m => m.node_id).sort(),
      } : null,
      latest_rotation: latestRotation ? {
        rotation_number: latestRotation.rotation_number,
        effective_round: latestRotation.effective_round,
        committee: latestRotation.committee.map(m => m.node_id).sort(),
      } : null,
      in_progress_rotation: {
        rotation_number: inProgressRotation,
        participation: participation.sort((a, b) => a.node_id.localeCompare(b.node_id)),
      },
      registered: registered.sort(),
      active_committee: activeCommittee,
      active_committee_size: activeCommittee.length,
      quorum: computeQuorum(activeCommittee.length),
      timestamp: nowIso(),
    });
  }));

  // §28: cluster-wide sync state. Returns self + every authorized peer
  // we've successfully probed via /tip/sync-status/1.0.0, with an
  // in_sync flag (same committed_round + same state_merkle_root) and
  // the top-level `in_sync` = all peers match. Ops dashboards use this
  // to verify N-node convergence at a glance.
  // Public, so anyone can check that the nodes agree. Shared for a second: the
  // state root is worked out for each answer built.
  const syncView = shared(SYNC_VIEW_MS, () => consensus.current.getSyncStatus());
  router.get("/sync-status", (_req, res) => {
    const cons = consensus?.current;
    if (!cons || typeof cons.getSyncStatus !== "function") {
      res.status(503).json({ error: "Consensus not running", sync_status: null });
      return;
    }
    try {
      res.json({ ...syncView() });
    } catch (err) {
      res.status(500).json({ error: `sync-status failed: ${err.message}` });
    }
  });

  return router;
}

module.exports = { createRouter };
