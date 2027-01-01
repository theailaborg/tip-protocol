"use strict";

const express = require("express");
const { PROTOCOL } = require("../../../shared/constants");
const PC = require("../../../shared/protocol-constants");
const { asyncHandler } = require("../middleware/error-handler");
const { nowIso } = require("../../../shared/time");
const { isOperator, operatorOnly, shared } = require("../middleware/operator-view");

const PUBLIC_VIEW_MS = 1000;

function createRouter({ dag, scoring, config, consensus, network }) {
  const router = express.Router();

  function buildHealth(full) {
    // Deep check: verify DB is actually readable
    let dbOk = true;
    let dagCount = 0;
    try {
      dagCount = dag.count();
    } catch {
      dbOk = false;
    }

    // Live network stats
    const net = network?.current;
    const cons = consensus?.current;
    const peerCount = net ? net.peerCount() : 0;
    const connectedPeers = net ? net.peers().map(p => p.toString()) : [];

    // Consensus halt check — report explicitly when sub-quorum so load
    // balancers / orchestrators can take this instance out of rotation
    // until it recovers. Monitors should alert on status=halted.
    let consensusHalt = null;
    try { consensusHalt = cons?.isConsensusHalted ? cons.isConsensusHalted() : null; }
    catch { /* best-effort — if the check itself throws, treat as unknown */ }

    let status, statusCode;
    if (!dbOk) { status = "degraded"; statusCode = 503; }
    else if (consensusHalt?.halted) { status = "halted"; statusCode = 503; }
    else { status = "ok"; statusCode = 200; }

    // Public on purpose: a new node reads it here to join (scripts/founding-peers.js).
    const bootstrapAddr = net && config.publicIp
      ? `/ip4/${config.publicIp}/tcp/${config.p2pPort || 4001}/p2p/${net.peerId}`
      : null;

    const body = {
      status,
      node_id: config.nodeRegisteredId || config.nodeId,
      node_type: config.nodeType,
      dag_count: dagCount,
      version: config.nodeVersion,
      protocol: PROTOCOL.version,
    };

    if (!full) {
      body.peers = { connected: peerCount };
      body.p2p = net ? { bootstrap_addr: bootstrapAddr } : null;
      body.timestamp = nowIso();
      if (cons) {
        const n = cons.stats().narwhal || {};
        body.consensus = {
          narwhal: {
            round: n.round, running: n.running, joinState: n.joinState,
            quorum: n.quorum, activeParticipants: n.activeParticipants, registeredNodes: n.registeredNodes,
            lastRoundAdvanceAt: n.lastRoundAdvanceAt, byzantineForkHalt: n.byzantineForkHalt ? true : null,
          },
        };
        if (consensusHalt) body.consensus.halt = { halted: !!consensusHalt.halted };
      }
      return { statusCode, body };
    }

    const mem = process.memoryUsage();
    Object.assign(body, {
      uptime_seconds: Math.floor(process.uptime()),
      p2p: net ? {
        peer_id: net.peerId,
        multiaddrs: net.multiaddrs(),
        bootstrap_addr: bootstrapAddr,
      } : null,
      peers: {
        connected: peerCount,
        peer_ids: connectedPeers,
      },
      memory_mb: {
        rss: Math.round(mem.rss / 1048576),
        heap_used: Math.round(mem.heapUsed / 1048576),
        heap_total: Math.round(mem.heapTotal / 1048576),
        external: Math.round((mem.external || 0) / 1048576),
        array_buffers: Math.round((mem.arrayBuffers || 0) / 1048576),
      },
      timestamp: nowIso(),
    });

    // Consensus stats (if running)
    if (cons) {
      body.consensus = cons.stats();
      if (consensusHalt) body.consensus.halt = consensusHalt;
    }

    return { statusCode, body };
  }

  // Public answer: is it up, which node, which version, is it keeping up.
  // The operator's token adds memory, peers and consensus counters.
  const publicHealth = shared(PUBLIC_VIEW_MS, () => buildHealth(false));
  router.get("/health", (req, res) => {
    const full = isOperator(req, config);
    if (full) res.set("Cache-Control", "no-store");
    const { statusCode, body } = full ? buildHealth(true) : publicHealth();
    res.status(statusCode).json({ ...body });
  });

  // Readiness (vs /health liveness): 200 only when caught-up, so an LB drains a
  // syncing node. Kept off /health so Docker doesn't flag catch-up as unhealthy.
  router.get("/ready", (req, res) => {
    let dbOk = true;
    try { dag.count(); } catch { dbOk = false; }

    const cons = consensus?.current;
    let halted = false;
    // fail closed: readiness must not report ready on an unknown halt state
    try { halted = !!cons?.isConsensusHalted?.()?.halted; } catch { halted = true; }

    let joinState = null;
    try { joinState = cons?.stats?.()?.narwhal?.joinState ?? null; } catch { /* not ready */ }

    const ready = dbOk && !halted && joinState === "ready";
    res.status(ready ? 200 : 503).json({ ready, db_ok: dbOk, halted, join_state: joinState });
  });

  router.get("/node/info", (req, res) => {
    res.json({
      node_id: config.nodeId,
      node_type: config.nodeType,
      region: config.region,
      dag_tx_count: dag.count(),
      protocol_version: PROTOCOL.version,
      node_version: config.nodeVersion,
      identity_count: dag.identityCount(),
      content_count: dag.contentCount(),
    });
  });

  router.get("/node/peers", operatorOnly(config), (req, res) => {
    const net = network?.current;
    res.json({
      connected: net ? net.peerCount() : 0,
      peers: net ? net.peers().map(p => p.toString()) : [],
    });
  });

  router.get("/node/registry", (req, res) => {
    res.json({ nodes: dag.getAllNodes() });
  });

  router.get("/constants", (req, res) => {
    // PC.effective() is a deep clone of the frozen genesis constants with
    // the values that now live in code laid over it (the retraction
    // penalty), so clients show what this node applies. A clone also lets
    // the boundary timestamp middleware rewrite *_ms fields in place
    // without touching the canonical instance.
    res.json({
      ...PC.effective(),
      media_limits: config.mediaLimits,
    });
  });

  router.get("/node/:nodeId", asyncHandler((req, res) => {
    const node = dag.getNode(req.params.nodeId);
    if (!node) throw { status: 404, error: "Node not found" };
    res.json(node);
  }));

  return router;
}

module.exports = { createRouter };
