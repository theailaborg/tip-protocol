/**
 * @file @tip-protocol/node/src/services/metrics-service.js
 * @description Builds the Prometheus exposition body for /metrics (§29).
 *
 * Walks consensus + network + DAG state and emits the Prometheus text
 * exposition format (v0.0.4). The route module just calls
 * `metricsService.buildBody()` and writes the string back as text/plain.
 *
 * Layout (section functions are small + named so each metric class is easy
 * to find / extend / remove):
 *
 *   processSection         — uptime, memory, node identity
 *   dagSection             — tx + cert counts
 *   registrySection        — federation roster (one row per registered node)
 *   networkSection         — libp2p peer counts (only when network is up)
 *   narwhalSection         — round, mempool, sync state, per-event counters
 *   bullsharkSection       — anchor commits, ordering, GC counters
 *   mempoolSection         — pending tx count + capacity
 *   antiEntropySection     — reconciliation + the divergence canary
 *   merkleRootSection      — current cert-DAG Merkle root (info metric)
 *   haltSection            — halt gauge + reason (split so the gauge is a
 *                            single label-free time series; reason rides on
 *                            a separate info metric, no churn on transitions)
 *
 * Final pass: `injectNodeLabel` adds a `node="<tip://node/...>"` label to
 * every metric row so dashboards group by real identity. Lines that already
 * have a `node="..."` label (e.g. `tip_node_registry_info` carries the
 * REGISTERED identity, not the emitter's) are skipped.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");

// Pure Prometheus text-format helpers live in lib/ — they're reusable
// from any emitter and don't belong in a TIP-specific service file.
const { line, gauge, counter, histogram } = require("../lib/prom-format");
const textIndex = require("../perceptual/text-index");
const { eventLoopMonitor } = require("../lib/event-loop-monitor");
const processErrors = require("../process-error-handler");
const { CONSENSUS } = require("../../../shared/protocol-constants");

// ── Section builders ──────────────────────────────────────────────────────
//
// Each returns either a single block string or an array of block strings.
// They take only what they need so they're easy to test or reuse.

function processSection(config) {
  const mem = process.memoryUsage();
  // Version stays off the sampled series: it is a label value that changes on
  // every release, which would fork the time series and show one node twice for
  // the whole lookback window. It lives on tip_node_build_info instead.
  const idLabels = {
    node_id: config.nodeRegisteredId || config.nodeId || "unknown",
  };
  return [
    // Which build a node is actually running. The version label is the release
    // when the image was built by the tag workflow, the package version otherwise.
    gauge("tip_node_build_info", "Build identity of this node, value is always 1. Labels carry the release version and the commit it was built from.", 1, {
      node_id: idLabels.node_id,
      version: config.nodeVersion || "unknown",
      commit: (process.env.TIP_BUILD_COMMIT || "unknown").slice(0, 12),
    }),
    gauge("tip_process_uptime_seconds", "Seconds since this node process started", Math.floor(process.uptime()), idLabels),
    ...(() => {
      // Disk visibility (2026-07-04 incident: silent disk-full caused state
      // divergence). statfs on the process root: same filesystem as the data
      // dir in every deploy layout, and never a host-mounted virtiofs path
      // that fabricates totals (macOS Docker showed 126TB for a 452GB disk).
      try {
        const st = require("fs").statfsSync("/");
        return [
          gauge("tip_disk_free_bytes", "Free bytes on the node's root filesystem", st.bavail * st.bsize),
          gauge("tip_disk_total_bytes", "Total bytes on the node's root filesystem", st.blocks * st.bsize),
        ];
      } catch { return []; }
    })(),
    gauge("tip_process_memory_rss_bytes", "Resident Set Size of the node process", mem.rss),
    gauge("tip_process_memory_heap_used_bytes", "Node heap bytes currently allocated", mem.heapUsed),
    gauge("tip_process_memory_heap_total_bytes", "Node heap capacity", mem.heapTotal),
    // Buffers and other off-heap memory: where a gossip backlog or stream buffers show up, invisible to heap_used.
    gauge("tip_process_memory_external_bytes", "Memory held by C++ objects bound to JS (Buffers, streams), outside the V8 heap", mem.external || 0),
    gauge("tip_process_memory_array_buffers_bytes", "ArrayBuffer and Buffer backing stores, a subset of external", mem.arrayBuffers || 0),
  ].join("\n");
}

/**
 * Event-loop delay over the last sampling window. The node runs consensus on
 * one thread; a stall here (sync crypto, merkle rebuild, GC) is what makes a
 * node miss libp2p deadlines and drop peers. Overlay max_ms against
 * tip_consensus_stale_ms to see whether a round-stall trails a loop-stall.
 */
function eventLoopSection() {
  const s = eventLoopMonitor.sample();
  const t = typeof eventLoopMonitor.totals === "function" ? eventLoopMonitor.totals() : null;
  const out = [
    gauge("tip_process_event_loop_lag_max_ms", "Max event-loop delay over the last 1s window (ms)", s.max_ms),
    gauge("tip_process_event_loop_lag_p99_ms", "p99 event-loop delay over the last 1s window (ms)", s.p99_ms),
    gauge("tip_process_event_loop_lag_mean_ms", "Mean event-loop delay over the last 1s window (ms)", s.mean_ms),
  ];
  if (t) {
    out.push(counter("tip_process_event_loop_lag_ms_sum", "Cumulative event-loop delay. The windowed gauges above cannot be averaged over a longer period; divide this by the _count series to get the mean over any window", t.delay_sum_ms));
    out.push(counter("tip_process_event_loop_lag_ms_count", "Event-loop delay samples taken.", t.delay_count));
    out.push(counter("tip_process_event_loop_active_ms_total", "Cumulative milliseconds the single consensus thread spent working rather than waiting.", t.active_ms));
    out.push(counter("tip_process_event_loop_idle_ms_total", "Cumulative milliseconds the single consensus thread spent idle. With the active series this gives thread saturation over any window: rate(active)/(rate(active)+rate(idle)).", t.idle_ms));
    out.push(gauge("tip_process_event_loop_utilization", "Fraction of wall clock the consensus thread spent working since the previous scrape (0 to 1). Sustained values near 1 mean the thread is saturated and will start missing network deadlines.", t.utilization));
  }
  return out.join("\n");
}

// Process-level error counters (process-error-handler). A family appears once
// its first error of that kind is seen; absence means zero (alert on increase()).
function processErrorSection() {
  const m = processErrors.getMetrics();
  const out = [];
  const family = (name, help, byKey, keyLabel) => {
    const keys = Object.keys(byKey);
    if (keys.length === 0) return;
    out.push(`# HELP ${name} ${help}`);
    out.push(`# TYPE ${name} counter`);
    for (const k of keys) out.push(line(name, byKey[k], { [keyLabel]: k }));
  };
  family("tip_process_uncaught_exceptions_total", "Uncaught exceptions since start, by classified category.", m.uncaught, "category");
  family("tip_process_unhandled_rejections_total", "Unhandled promise rejections since start, by category.", m.unhandled, "category");
  family("tip_process_fatal_errors_total", "Errors flagged fatal-severity by driver code (e.g. store corruption); observe-only, does NOT halt the node.", m.fatal, "category");
  family("tip_safe_timer_threw_total", "safeTimer callback throws/rejections since start, by timer label.", m.timer, "label");
  return out.length ? out.join("\n") : null;
}

/**
 * Per-peer certificate arrival delay. Emitted as sum + count rather than a
 * pre-computed average so a dashboard can take rate(sum)/rate(count) over any
 * window. This is the number that says whether a peer is close enough to have
 * its certificates used as parents: a delay approaching the round time means
 * they arrive after the round they belong to has already closed.
 */
/**
 * Per-peer round-trip time, measured by the heartbeat ping/pong. Emitted as
 * sum + count for a windowed average, plus the last sample. This is the only
 * direct latency measurement the node makes, and the figure that decides
 * whether its certificates can complete a round trip inside one round.
 */
function peerRttSection(stats) {
  const byPeer = (stats && stats.heartbeat && stats.heartbeat.rtt) || {};
  const peers = Object.keys(byPeer);
  if (peers.length === 0) return null;
  const out = [
    "# HELP tip_peer_rtt_ms_sum Total heartbeat round-trip milliseconds to a peer. Divide by the _count series for the average.",
    "# TYPE tip_peer_rtt_ms_sum counter",
    "# HELP tip_peer_rtt_ms_count Heartbeat round trips sampled for this peer.",
    "# TYPE tip_peer_rtt_ms_count counter",
    "# HELP tip_peer_rtt_last_ms Most recent heartbeat round-trip time to this peer.",
    "# TYPE tip_peer_rtt_last_ms gauge",
  ];
  for (const peer of peers) {
    const e = byPeer[peer] || {};
    out.push(line("tip_peer_rtt_ms_sum", Number(e.sumMs) || 0, { peer }));
    out.push(line("tip_peer_rtt_ms_count", Number(e.count) || 0, { peer }));
    out.push(line("tip_peer_rtt_last_ms", Number(e.lastMs) || 0, { peer }));
  }
  return out.join("\n");
}

function certArrivalSection(stats) {
  const byPeer = (stats && stats.narwhal && stats.narwhal.arrivalDelay) || {};
  const peers = Object.keys(byPeer);
  if (peers.length === 0) return null;
  const out = [
    "# HELP tip_cert_arrival_delay_ms_sum Total milliseconds between a peer certificate's own timestamp and this node receiving it. Divide by the _count series for the average.",
    "# TYPE tip_cert_arrival_delay_ms_sum counter",
    "# HELP tip_cert_arrival_delay_ms_count Peer certificates sampled for arrival delay.",
    "# TYPE tip_cert_arrival_delay_ms_count counter",
  ];
  for (const peer of peers) {
    const e = byPeer[peer] || {};
    out.push(line("tip_cert_arrival_delay_ms_sum", Number(e.sumMs) || 0, { peer }));
    out.push(line("tip_cert_arrival_delay_ms_count", Number(e.count) || 0, { peer }));
  }
  return out.join("\n");
}

function dagSection(dag) {
  let txCount = 0, certCount = 0, identityCount = 0, contentCount = 0;
  try { txCount = dag.count?.() ?? 0; } catch { /* ignore */ }
  try { certCount = dag.certificateCount?.() ?? 0; } catch { /* ignore */ }
  try { identityCount = dag.identityCount?.() ?? 0; } catch { /* ignore */ }
  try { contentCount = dag.contentCount?.() ?? 0; } catch { /* ignore */ }
  // Memory-to-disk distance: the only gauges not fed by the mirror, so the
  // only signal when persistence wedges while memory runs on (2026-07-10).
  let ps = { queue_depth: 0, oldest_pending_ms: 0, last_settled_age_ms: 0, parity_last_ok_age_ms: -1 };
  try { ps = dag.persistenceStats?.() ?? ps; } catch { /* ignore */ }
  return [
    gauge("tip_dag_tx_count", "Total transactions committed to the DAG", txCount),
    gauge("tip_dag_cert_count", "Certificates currently in the DAG (bounded by cert GC)", certCount),
    gauge("tip_dag_identity_count", "Verified identities (total TIP IDs) in canonical state, all statuses", identityCount),
    gauge("tip_dag_content_count", "Registered content items (total CTIDs) in canonical state, all statuses", contentCount),
    gauge("tip_db_write_queue_depth", "Pending writes in the fire-and-forget persistence chain", ps.queue_depth),
    gauge("tip_db_oldest_pending_write_ms", "Age of the oldest unsettled DB write; alert threshold well below the 60s fail-stop", ps.oldest_pending_ms),
    gauge("tip_db_last_write_settled_age_ms", "Time since the persistence chain last settled a write", ps.last_settled_age_ms),
    gauge("tip_db_parity_last_ok_age_ms", "Time since the memory-vs-DB parity probe last verified all canonical tables equal; -1 = not yet run, alert when > 3x probe interval", ps.parity_last_ok_age_ms),
  ].join("\n");
}

/**
 * Federation roster — one row per registered node from THIS emitter's DAG
 * view. Lets dashboards show offline-but-registered nodes alongside live
 * ones. The `node` label here is the REGISTERED identity, distinct from
 * the emitter — `injectNodeLabel` knows to leave these rows alone.
 */
function registrySection(dag) {
  let allNodes = [];
  try { allNodes = (dag.getAllNodes && dag.getAllNodes()) || []; } catch { /* ignore */ }

  const out = [];
  if (allNodes.length > 0) {
    out.push(`# HELP tip_node_registry_info Federation roster from this node's DAG. One line per registered node, value 1. The 'node' label is the REGISTERED identity, not the emitter.`);
    out.push(`# TYPE tip_node_registry_info gauge`);
    for (const n of allNodes) {
      out.push(line("tip_node_registry_info", 1, {
        node: n.node_id || "",
        name: n.name || "",
        status: n.status || "unknown",
      }));
    }
  }
  out.push(gauge("tip_dag_registered_nodes", "Total nodes in the DAG registry (active + inactive)", allNodes.length));
  return out.join("\n");
}

function networkSection(network, dag) {
  const net = network?.current;
  if (!net) return "";

  const out = [
    gauge("tip_network_peers_authorized", "Count of peers that completed TIP handshake and are currently connected", net.peerCount?.() ?? 0),
    gauge("tip_network_direct_peers", "Count of peers in gossipsub DirectPeers mesh (bypass random mesh selection)", (net.directPeers?.() || []).length),
  ];

  // Connection-churn counters. The gauges above only show the current count;
  // a node that drops and reconnects between two scrapes is invisible to them.
  // rate() over these exposes the flap that "node goes offline randomly" is.
  const cm = (net.metrics?.()) || {};
  out.push(counter("tip_network_peer_connects_total", "libp2p peer:connect events since process start", cm.connects));
  out.push(counter("tip_network_peer_disconnects_total", "libp2p peer:disconnect events since process start", cm.disconnects));
  // The unlabelled total counts drops THIS node observed; the per-peer split says who dropped.
  const byPeer = cm.disconnects_by_peer || {};
  if (Object.keys(byPeer).length > 0) {
    out.push("# HELP tip_network_peer_disconnects_by_peer_total libp2p peer:disconnect events since process start, by the peer that dropped");
    out.push("# TYPE tip_network_peer_disconnects_by_peer_total counter");
    for (const [peer, n] of Object.entries(byPeer)) out.push(line("tip_network_peer_disconnects_by_peer_total", Number(n) || 0, { peer }));
  }
  out.push(counter("tip_network_connection_closes_total", "libp2p connection:close events (incl. pre-auth), the rawest flap signal", cm.conn_closes));
  out.push(counter("tip_network_handshakes_initiated_total", "Full ML-DSA handshakes this node initiated (no-op skips excluded)", cm.handshakes_initiated));
  out.push(counter("tip_network_rehandshakes_total", "Re-handshakes of connected-but-unauthorized peers", cm.rehandshakes));
  out.push(counter("tip_network_fast_reauths_total", "Retired, always 0: every reconnect runs the full handshake", cm.fast_reauths));
  out.push(counter("tip_network_gossip_relayed_total", "Gossip accepted from an authorized neighbor that is not its author (a missing direct link)", cm.gossip_relayed || 0));
  out.push(counter("tip_network_gossip_unauthorized_source_ignored_total", "Gossip refused because the delivering connection never completed the handshake", cm.gossip_unauthorized_source_ignored || 0));
  out.push(counter("tip_network_gossip_unregistered_author_ignored_total", "Gossip refused because its author is not a registered node", cm.gossip_unregistered_author_ignored || 0));
  out.push(counter("tip_network_gossip_stale_ignored_total", "Late gossip consensus drops as stale anyway (an old batch, or an old certificate already stored), not forwarded", cm.gossip_stale_ignored || 0));
  out.push(counter("tip_network_handshake_fallback_initiations_total", "Handshakes started by the higher-id side because the lower-id side had not", cm.handshake_fallback_initiations || 0));
  out.push(counter("tip_network_gossip_forget_failures_total", "Ignored gossip whose seen mark could not be cleared", cm.gossip_forget_failures || 0));
  out.push(gauge("tip_network_gossipsub_internals_ok", "1 when the gossipsub internals gossip trust relies on are present", cm.gossipsub_internals_ok == null ? 1 : cm.gossipsub_internals_ok));
  out.push(counter("tip_network_handshakes_v2_completed_total", "Peer handshakes completed with the v2 challenge-response", cm.handshakes_v2_completed || 0));
  out.push(counter("tip_network_handshakes_v1_completed_total", "Peer handshakes completed with the older v1 (peers on an older release)", cm.handshakes_v1_completed || 0));
  out.push(counter("tip_network_handshakes_v1_refused_total", "v1 handshakes refused (v2 required, or the peer already proved v2)", cm.handshakes_v1_refused || 0));
  out.push(counter("tip_network_duplicate_connections_denied_total", "Second connections refused for a peer id already authorized on a live connection", cm.duplicate_connections_denied || 0));
  out.push(counter("tip_network_stale_connections_replaced_total", "Trusted connections found dead and closed so a newcomer could handshake", cm.stale_connections_replaced || 0));
  out.push(gauge("tip_network_p2p_key_secret", "1 when this node uses a secret network key (TIP_P2P_KEY_MODE=secret)", cm.p2p_key_secret || 0));
  out.push(gauge("tip_network_p2p_bindings_known", "Registered nodes whose signed network identity this node knows", cm.p2p_bindings_known || 0));
  out.push(counter("tip_network_p2p_bindings_published_total", "Signed network identity announcements this node published", cm.p2p_bindings_published || 0));
  out.push(counter("tip_network_p2p_bindings_rejected_total", "Network identity announcements refused (bad signature or malformed)", cm.p2p_bindings_rejected || 0));
  out.push(counter("tip_network_handshake_busy_replies_total", "Handshakes answered busy at capacity (the peer retries)", cm.handshake_busy_replies || 0));
  out.push(counter("tip_network_stray_connections_closed_total", "Extra connections of an authorized peer closed after the handshake", cm.stray_connections_closed || 0));
  out.push(counter("tip_network_gossip_streams_healed_total", "Gossip streams recreated on a peer's trusted connection", cm.gossip_streams_healed || 0));
  out.push(counter("tip_network_gossip_streams_refused_total", "Inbound gossip streams refused (not on the trusted connection, or over a limit)", cm.gossip_streams_refused || 0));
  out.push(gauge("tip_network_gossip_stream_gate", "1 when inbound gossip streams are gated to trusted connections", cm.gossip_stream_gate == null ? 1 : cm.gossip_stream_gate));
  out.push(counter("tip_network_backlog_disconnects_total", "Peers redialed because their queued, unread gossip stayed over the cap", cm.backlog_disconnects || 0));
  const backlog = cm.outbound_backlog_by_peer || {};
  if (Object.keys(backlog).length) {
    out.push("# HELP tip_network_peer_outbound_backlog_bytes Gossip bytes queued for a peer and not yet read by it");
    out.push("# TYPE tip_network_peer_outbound_backlog_bytes gauge");
    for (const [peer, n] of Object.entries(backlog)) out.push(line("tip_network_peer_outbound_backlog_bytes", Number(n) || 0, { peer }));
  }
  out.push(counter("tip_network_force_redials_total", "Transport rebuilds (force-close + re-dial) after sustained one-directional send failures to a peer", cm.force_redials));
  out.push(counter("tip_network_bootstrap_rearms_total", "Bootstrap retry chains re-armed by the isolation backstop. Non-zero means this node lost every peer with no retry pending, which before the backstop left it isolated indefinitely", (typeof network.bootstrapRearms === "function" ? network.bootstrapRearms() : 0)));

  // Per-peer outbound delivery health: a peer whose send failures climb (or whose
  // last-ok age grows) while it stays connected is the silent one-directional
  // partition; force_redials above is the auto-heal response.
  const channels = (net.channelHealth?.()) || [];
  if (channels.length > 0) {
    out.push("# HELP tip_network_peer_send_failures_total Outbound direct-stream send failures to a peer since process start.");
    out.push("# TYPE tip_network_peer_send_failures_total counter");
    out.push("# HELP tip_network_peer_send_consecutive_failures Consecutive outbound send failures to a peer right now (resets on success or force-redial).");
    out.push("# TYPE tip_network_peer_send_consecutive_failures gauge");
    out.push("# HELP tip_network_peer_last_send_ok_age_ms Milliseconds since the last successful outbound send to a peer; high while connected means a broken outbound push.");
    out.push("# TYPE tip_network_peer_last_send_ok_age_ms gauge");
    for (const c of channels) {
      const peer = String(c.tipNodeId || c.peerId || "?").slice(-12);
      out.push(line("tip_network_peer_send_failures_total", c.sendFail, { peer }));
      out.push(line("tip_network_peer_send_consecutive_failures", c.consecutiveFail, { peer }));
      out.push(line("tip_network_peer_last_send_ok_age_ms", c.lastOkAgeMs, { peer }));
    }
  }

  // GossipSub RANDOM-mesh size per topic. TIP pins committee members via
  // DirectPeers, so this is expected to be ~0 and is NOT the connectivity
  // signal; use tip_network_direct_peers / tip_network_connectivity_complete.
  // Kept only as a fallback-health indicator: if DirectPeers ever fails, cert
  // propagation would lean on this mesh, and a non-trivial value here would
  // signal that fallback is active.
  const mesh = (net.meshPeers?.()) || {};
  const meshTopics = Object.entries(mesh);
  if (meshTopics.length > 0) {
    out.push("# HELP tip_network_gossip_mesh_peers GossipSub random-mesh peer count per topic. Expected ~0 under DirectPeers; non-zero means cert propagation fell back to the random mesh. For committee connectivity use tip_network_direct_peers.");
    out.push("# TYPE tip_network_gossip_mesh_peers gauge");
    for (const [topic, n] of meshTopics) out.push(line("tip_network_gossip_mesh_peers", n, { topic }));
  }

  const authorized = net.authorizedPeers ? net.authorizedPeers() : {};
  const peerTipIds = Object.values(authorized).filter(Boolean);

  // Resolve TIP IDs → human-readable names via the local registry. Falls
  // back to the short TIP ID for peers whose registry row hasn't replicated
  // yet (boot ordering: the libp2p connection authorizes faster than the
  // DAG row propagates on a cold join). The lookup is cheap — registry is
  // an in-memory map keyed by TIP ID.
  function resolveName(tipId) {
    try {
      const node = dag?.getNode?.(tipId);
      if (node?.name) return node.name;
    } catch { /* fall through */ }
    return tipId.slice(0, 16);
  }
  const peerNames = peerTipIds.map(resolveName).sort();

  // Per-peer connectivity, two views of the same data:
  //
  // (1) tip_network_peer_connection — one line per (self, peer) directed
  //     edge. The `peer` label is the canonical TIP ID — best for
  //     diagnosing asymmetric drops (A→B exists but B→A doesn't) where
  //     identity stability matters. Use when you need the raw graph.
  //
  // (2) tip_network_peer_list — single line per emitter with all peer
  //     NAMES pre-joined into a comma-separated label, sorted alphabetically.
  //     Best for at-a-glance dashboards: "node X is connected to: A, B, C"
  //     in one row. Names are stable across reconnects (tied to registered
  //     identity, not libp2p peer ID) so the label value churns less
  //     than a TIP-ID-based encoding would.
  //
  // (1) is canonical (one time series per edge), (2) is a convenience
  // view optimised for human readability.
  if (peerTipIds.length > 0) {
    out.push(`# HELP tip_network_peer_connection Directed edge: emitter (node label) is currently connected to (peer label, canonical TIP ID). Value is always 1; the labels carry the topology.`);
    out.push(`# TYPE tip_network_peer_connection gauge`);
    for (const tipPeerId of peerTipIds.slice().sort()) {
      out.push(line("tip_network_peer_connection", 1, { peer: tipPeerId }));
    }
  }
  out.push(`# HELP tip_network_peer_list Comma-separated NAMES of peers this emitter is currently connected to (sorted alphabetically; falls back to short TIP ID for peers whose registry row hasn't replicated yet). Value is the peer count.`);
  out.push(`# TYPE tip_network_peer_list gauge`);
  out.push(line("tip_network_peer_list", peerTipIds.length, { peers: peerNames.join(",") }));

  return out.join("\n");
}

function narwhalSection(s) {
  const n = s.narwhal || {};
  const nm = n.metrics || {};
  return [
    gauge("tip_narwhal_current_round", "Current consensus round Narwhal is working on", n.round),
    gauge("tip_narwhal_syncing", "1 if Narwhal is in sync mode (round production suppressed while catching up); 0 if ready", n.joinState === "syncing" ? 1 : 0),
    // Tri-state join FSM exposed as three indicator gauges. Dashboards can
    // mux these into one column or chart the timeline of transitions.
    gauge("tip_narwhal_join_state_ready", "1 when Narwhal is ready (cert production active)", n.joinState === "ready" ? 1 : 0),
    gauge("tip_narwhal_join_state_catching_up", "1 when Narwhal is catching_up (cert tail closing, no production)", n.joinState === "catching_up" ? 1 : 0),
    gauge("tip_narwhal_join_state_syncing", "1 when Narwhal is syncing (snapshot installing)", n.joinState === "syncing" ? 1 : 0),
    gauge("tip_narwhal_sync_duration_seconds", "Seconds since the node entered syncing; 0 when not syncing. Sustained > 3× round timeout means sync attempts are looping",
      n.joinState === "syncing" && n.syncEnteredAt ? Math.floor((nowMs() - n.syncEnteredAt) / 1000) : 0),
    gauge("tip_narwhal_catching_up_duration_seconds", "Seconds since the node entered catching_up; 0 when not catching_up. Sustained > 10× round timeout flips back to syncing for a fresher snapshot",
      n.joinState === "catching_up" && n.catchingUpEnteredAt ? Math.floor((nowMs() - n.catchingUpEnteredAt) / 1000) : 0),
    gauge("tip_narwhal_catch_up_target", "Round the cert tail must reach for catching_up to promote to ready; 0 when not catching up",
      n.catchUpTarget || 0),
    gauge("tip_narwhal_certificates_this_round", "Certificates collected for current round", n.certificatesThisRound),
    gauge("tip_narwhal_batches_this_round", "Batches received for current round (incl. self)", n.batchesThisRound),
    gauge("tip_narwhal_pending_certs", "Cert waiters parked because parents missing from DAG", n.pendingCerts),
    gauge("tip_narwhal_quorum", "Current quorum threshold (2f+1 of active committee)", n.quorum),
    gauge("tip_narwhal_active_participants", "Active committee size (DAG-derived)", n.activeParticipants),
    gauge("tip_narwhal_registered_nodes", "Total registered nodes (includes inactive)", n.registeredNodes),
    gauge("tip_narwhal_mempool_size", "Pending txs in mempool", n.mempoolSize),
    // #93: byzantine-fork halt visibility. The forked node emits halted=1; the
    // round it diverged at is fork_round. A halted node stops participating and
    // auto-retries snapshot recovery until it heals (or an operator steps in).
    gauge("tip_consensus_byzantine_fork_halted", "1 if THIS node is halted on a byzantine fork (state divergence vs the majority); 0 otherwise. The forked node is the one emitting 1.", n.byzantineForkHalt ? 1 : 0),
    gauge("tip_consensus_byzantine_fork_round", "Round at which this node's byzantine fork was detected (atRound); 0 when not forked.", n.byzantineForkHalt?.atRound || 0),
    counter("tip_narwhal_rounds_advanced_total", "Total consensus rounds advanced since process start", nm.rounds_advanced),
    counter("tip_narwhal_batches_received_total", "Total batches received (own + peer)", nm.batches_received),
    counter("tip_narwhal_certs_received_total", "Total certificates received from peers", nm.certs_received),
    counter("tip_narwhal_certs_parked_total", "Certs parked on missing-parent waiter", nm.certs_parked),
    counter("tip_narwhal_own_batch_uncertified_total", "Rounds where this node's own batch failed to certify, empty or not. A registered non-committee node carries no traffic, so this is the only visible signal that it cannot earn its way into the committee", nm.my_batches_uncertified),
    counter("tip_narwhal_own_certs_sealed_total", "Rounds where this node did seal its own certificate. Divided by rounds advanced this is the seal rate, which decides whether a registered node can earn committee admission", nm.own_certs_sealed),
    counter("tip_narwhal_batch_cuts_failed_total", "Rounds whose batch went out empty because none could be made from the mempool's records", nm.batch_cuts_failed),
    counter("tip_narwhal_own_batch_orphaned_total", "Subset of the above where the uncertified batch carried transactions (delay, not loss: they are requeued)", nm.my_batches_orphaned),
    counter("tip_narwhal_sealed_txs_requeued_total", "Txs from this node's own certificates that no committed anchor reached, put back in the mempool. Rising means this node's certificates often land too late to be linked", nm.sealed_txs_requeued),
    counter("tip_narwhal_sealed_requeue_before_activation_total", "Txs that were due for requeue before the activation and were left alone", nm.sealed_requeue_before_activation),
    counter("tip_narwhal_sealed_requeue_budget_spent_total", "Txs left alone after the requeue budget; the cert GC sweep records them if they never commit", nm.sealed_requeue_budget_spent),
    counter("tip_narwhal_sealed_certs_unreachable_total", "Own certificates no other committee member's certificate reaches, 3 rounds after their round (deterministic commit rule); their txs go back to the mempool at once. Rising means this node's certificates land too late to be named", nm.sealed_certs_unreachable),
    counter("tip_narwhal_sealed_unreachable_txs_requeued_total", "Txs put back in the mempool from own certificates no other member reaches", nm.sealed_unreachable_txs_requeued),
    counter("tip_narwhal_sealed_unreachable_budget_spent_total", "Txs past 64 such requeues, from then on requeued every 30 rounds", nm.sealed_unreachable_budget_spent),
    counter("tip_narwhal_certs_unblocked_total", "Parked certs unblocked when parents arrived", nm.certs_unblocked),
    counter("tip_narwhal_certs_rejected_parents_total", "Peer certs refused for referencing fewer than a quorum of the previous round's committee (deterministic commit rule)", nm.certs_rejected_parents),
    counter("tip_narwhal_seals_waiting_parents_total", "Own batches held because fewer than a quorum of previous-round committee parents were stored", nm.seals_waiting_parents),
    counter("tip_narwhal_batches_rejected_parents_total", "Peer batches not signed: their parent set would not form a valid certificate (deterministic commit rule)", nm.batches_rejected_parents),
    counter("tip_narwhal_batches_rejected_time_total", "Peer batches not signed: time missing or too far ahead of this node's clock (deterministic commit rule)", nm.batches_rejected_time),
    counter("tip_narwhal_batches_unparked_total", "Peer batches released once every parent they name was stored (deterministic commit rule)", nm.batches_unparked),
    counter("tip_narwhal_batches_parked_dropped_total", "Peer batches held for parents and dropped: too far ahead, or the bounded hold was full", nm.batches_parked_dropped),
    counter("tip_narwhal_own_batches_resent_total", "Own batches sent again after a restart in the same round (deterministic commit rule)", nm.own_batches_resent),
    counter("tip_narwhal_parent_fetches_total", "Requests to a batch's author for parents it names that gossip had not brought (deterministic commit)", nm.parent_fetches),
    counter("tip_narwhal_messages_unreadable_total", "Batches and certificates refused before they were decoded, for holding too many fields", nm.messages_unreadable),
    counter("tip_narwhal_writes_refused_total", "Tries to store a vote or an own batch again that the database refused (busy; deterministic commit)", nm.writes_refused),
    counter("tip_narwhal_batches_waiting_late_parent_total", "Own batches that waited for a late previous-round certificate (deterministic commit rule)", nm.batches_waiting_late_parent),
    counter("tip_narwhal_own_batch_superseded_total", "Own batches superseded by an own certificate already sealed at the round; their txs go back to the mempool", nm.my_batches_superseded),
    counter("tip_narwhal_batches_rejected_too_old_total", "Peer batches not signed: older than the late-batch horizon or below the stored votes floor", nm.batches_rejected_too_old),
    counter("tip_narwhal_batches_parked_parents_total", "Peer batches held until every parent they name is stored (deterministic commit rule)", nm.batches_parked_parents),
    counter("tip_narwhal_pending_certs_pruned_total", "Stale parked certs dropped by §2 GC on round advance", nm.pending_certs_pruned),
    counter("tip_narwhal_equivocation_refused_total", "§1 equivocation attempts refused (vote-digest mismatch)", nm.equivocation_refused),
    counter("tip_narwhal_fast_forwards_total", "Round fast-forwards triggered by higher-round batch", nm.fast_forwards),
    counter("tip_narwhal_retries_total", "Retry broadcasts of own batch/cert while stuck", nm.retries),
    counter("tip_narwhal_acks_rebroadcast_total", "Cached acks re-broadcast on duplicate batch arrival (dropped-ack recovery)", nm.acks_rebroadcast),
    counter("tip_narwhal_acks_sent_direct_total", "BatchAcks delivered via direct libp2p stream (#46 structural fix)", nm.acks_sent_direct),
    counter("tip_narwhal_acks_sent_fallback_total", "BatchAcks that fell back to gossipsub after direct-stream failure", nm.acks_sent_fallback),
  ].join("\n");
}

function bullsharkSection(s) {
  const b = s.bullshark || {};
  const bm = b.metrics || {};
  return [
    gauge("tip_bullshark_last_committed_round", "Last round where an anchor was committed", b.lastCommittedRound),
    gauge("tip_bullshark_commit_waiting_seconds", "How long the commit has waited for a certificate this node does not have (0 when it waits for none). More than 30 needs a look: rounds go on while nothing is committed.", Math.round((b.commitWaitingMs || 0) / 1000)),
    gauge("tip_bullshark_ordered_certificates", "Certs marked ordered (bounded cache, see ORDERED_HASH_CACHE_SIZE)", b.orderedCertificates),
    gauge("tip_bullshark_consensus_index", "Monotonic commit counter (§15) — advances on every real activity-commit", b.consensusIndex),
    counter("tip_bullshark_anchors_committed_total", "Total anchor certs committed by Bullshark", bm.anchors_committed),
    counter("tip_bullshark_anchors_no_support_total", "Anchor candidates that failed the 2f+1 support check", bm.anchors_no_support),
    counter("tip_bullshark_det_anchors_applied_total", "Anchors applied under the deterministic commit rule", bm.det_anchors_applied),
    counter("tip_bullshark_anchors_committed_linked_total", "Anchors committed because a later directly committed anchor reaches them (deterministic commit rule)", bm.anchors_committed_linked),
    counter("tip_bullshark_txs_committed_total", "Transactions committed to derived state", bm.txs_committed),
    counter("tip_bullshark_certs_pruned_total", "Certs pruned from SQLite by §2 GC", bm.certs_pruned),
    counter("tip_bullshark_gc_runs_total", "Successful §2 GC runs", bm.gc_runs),
    counter("tip_bullshark_gc_failures_total", "GC attempts that threw (SQLite error, etc.)", bm.gc_failures),
    counter("tip_bullshark_gc_unordered_txs_recorded_total", "Txs in this node's own certificates that GC was about to prune uncommitted, recorded as sealed_never_committed", bm.gc_unordered_txs_recorded),
    counter("tip_commit_score_cause_mismatches_total", "Score changes in live rounds that did not match the record that caused them", Number(s.commitHandler?.metrics?.score_cause_mismatches || 0)),
    counter("tip_commit_score_cause_rejected_total", "Score changes refused because they did not match the record that caused them", Number(s.commitHandler?.metrics?.score_cause_rejected || 0)),
    counter("tip_commit_in_anchor_duplicates_skipped_total", "Second copies of one tx_id inside a single anchor, skipped by commit-handler (from the sealed-requeue activation)", Number(s.commitHandler?.metrics?.in_anchor_duplicates_skipped || 0)),
    counter("tip_commit_copies_passed_over_total", "Copies of a record with a wrong id or signature, passed over at commit (from the records round)", Number(s.commitHandler?.metrics?.copies_passed_over || 0)),
  ].join("\n");
}

function mempoolSection(s) {
  const m = s.mempool || {};
  const c = m.counters || {};
  const out = [
    gauge("tip_mempool_size", "Pending tx count in mempool (gauge — may miss transients on busy networks; pair with tip_mempool_received_total)", m.size),
    // Cumulative counters — never miss transient tx flow that gauges
    // can sample-through. rate(tip_mempool_received_total[1m]) = submit
    // rate; rate(tip_mempool_drained_total[1m]) = batched-into-cert rate.
    counter("tip_mempool_received_total", "Cumulative txs accepted into the mempool since process start", c.received_total),
    counter("tip_mempool_drained_total", "Cumulative txs drained from the mempool into Narwhal batches", c.drained_total),
    counter("tip_mempool_evicted_total", "Cumulative txs evicted from the mempool for exceeding TTL", c.evicted_total),
    counter("tip_mempool_rejected_total", "Cumulative submit attempts rejected (full / duplicate / malformed)", c.rejected_total),
  ];
  if (m.capacity != null) out.push(gauge("tip_mempool_capacity", "Maximum mempool size", m.capacity));
  return out.join("\n");
}

/**
 * §4 + #34 — chain-of-trust committee rotation metrics.
 *
 * Five metrics surfacing rotation health:
 *   - current_rotation_number: which rotation are we in (gauge from DAG)
 *   - rotation_proposals_total: leader has tried to propose (bullshark counter)
 *   - rotation_committed_total: rotation tx committed (derived from
 *     committee_history row count, excluding genesis bootstrap)
 *   - rotation_failures_total: rotation tx rejected at commit time
 *     (derived from tx_rejections rows where tx_type='COMMITTEE_ROTATION')
 *   - chain_walk_failures_total: snapshot import rejected for chain-of-trust
 *     break (snapshot-handler counter)
 */
function committeeSection(s, dag) {
  let currentRotation = 0;
  let totalRotations = 0;
  let committedTotal = 0;
  let failuresTotal = 0;

  try {
    const latest = dag.getLatestRotation && dag.getLatestRotation();
    currentRotation = latest ? latest.rotation_number : 0;
  } catch { /* ignore */ }

  try {
    if (typeof dag.getRotationsFromGenesis === "function") {
      // Cheap on a tiny table (~50 rows over years).
      let n = 0;
      for (const _ of dag.getRotationsFromGenesis()) n++;
      totalRotations = n;
      // Genesis (rotation 0) is bootstrap, not a "committed rotation".
      committedTotal = Math.max(0, n - 1);
    }
  } catch { /* ignore */ }

  // O(1) commit-handler counter; replaces a per-scrape 10k-row tx_rejection scan.
  failuresTotal = Number(s.commitHandler?.metrics?.committee_rotation_failures || 0);

  const proposals = (s.bullshark?.metrics?.committee_rotation_proposals) || 0;
  const chainWalkFailures = (s.snapshotHandler?.metrics?.chain_walk_failures) || 0;

  // Committee admission progress: per-member presence buckets accrued for the
  // in-progress rotation window vs the full-day bar, plus whether each member
  // is in the active committee now. Lets operators watch a late joiner climb
  // from registered-but-pending to admitted.
  const participationLines = [];
  try {
    const required = Math.ceil(
      (CONSENSUS.EPOCH_PARTICIPATION_BUCKETS *
        CONSENSUS.COMMITTEE_ROTATION_PARTICIPATION_PCT_OF_INTERVAL) / 100);
    participationLines.push(gauge("tip_committee_participation_required",
      "Presence buckets a registered node must show in a rotation window to be admitted to the committee (full-day bar, ceil(buckets*pct/100); the boundary scales it to best-observed presence); genesis members are exempt", required));
    // The window currently accruing is the latest rotation in committee_history;
    // its tally decides admission at the next time boundary. Fall back to the
    // just-finished window right after a boundary, before the new one ticks.
    const round = Number(s.bullshark?.lastCommittedRound || 0);
    const latestRotation = (typeof dag.getLatestRotation === "function") ? dag.getLatestRotation() : null;
    const accruing = latestRotation ? latestRotation.rotation_number : 0;
    const getPart = typeof dag.getRotationParticipation === "function"
      ? (r) => dag.getRotationParticipation(r) || [] : () => [];
    let tallies = getPart(accruing);
    if (tallies.length === 0 && accruing > 0) tallies = getPart(accruing - 1);
    const members = new Set();
    try {
      const rec = dag.getCommitteeAtRound && dag.getCommitteeAtRound(round);
      let list = rec && (rec.committee ?? rec.members);
      if (typeof list === "string") { try { list = JSON.parse(list); } catch { list = []; } }
      if (Array.isArray(list)) for (const m of list) members.add(typeof m === "string" ? m : (m && (m.node_id || m.id)));
    } catch { /* ignore */ }
    if (tallies.length > 0) {
      participationLines.push("# HELP tip_committee_participation_credits Presence buckets a member has accrued for the in-progress rotation window (label member identifies the node). Compare against tip_committee_participation_required.");
      participationLines.push("# TYPE tip_committee_participation_credits gauge");
      participationLines.push("# HELP tip_committee_member 1 if the member is in the active committee at the current round, else 0 (registered but not yet admitted).");
      participationLines.push("# TYPE tip_committee_member gauge");
      participationLines.push("# HELP tip_committee_participation_count Raw presence count this rotation (anchors the member appeared in). The absolute number; see the pct series for the figure admission is judged on.");
      participationLines.push("# TYPE tip_committee_participation_count gauge");
      participationLines.push("# HELP tip_committee_participation_pct_of_best Presence this rotation as a percentage of the best-performing node, summed across buckets. Admission is decided per bucket, so this is an indicator rather than the test itself: read tip_committee_participation_credits against _required for the actual verdict. A member far below the pct_required line will not be admitted however long it stays connected.");
      participationLines.push("# TYPE tip_committee_participation_pct_of_best gauge");
      const bestCount = tallies.reduce((m, t) => Math.max(m, Number(t.count) || 0), 0);
      for (const t of tallies) {
        const member = String(t.node_id || "");
        const count = Number(t.count) || 0;
        participationLines.push(line("tip_committee_participation_credits", t.buckets || 0, { member }));
        participationLines.push(line("tip_committee_member", members.has(t.node_id) ? 1 : 0, { member }));
        participationLines.push(line("tip_committee_participation_count", count, { member }));
        participationLines.push(line("tip_committee_participation_pct_of_best", bestCount > 0 ? Math.round((count * 1000) / bestCount) / 10 : 0, { member }));
      }
      participationLines.push("# HELP tip_committee_participation_pct_required Percentage of the best node a member must reach for its presence to count. Compare against tip_committee_participation_pct_of_best.");
      participationLines.push("# TYPE tip_committee_participation_pct_required gauge");
      participationLines.push(line("tip_committee_participation_pct_required", CONSENSUS.EPOCH_BUCKET_PRESENCE_PCT, {}));
    }
  } catch { /* ignore */ }

  return [
    gauge("tip_committee_current_rotation_number", "Latest rotation_number in committee_history (0 = genesis bootstrap, no rotation has fired yet)", currentRotation),
    gauge("tip_committee_history_size", "Total rows in committee_history (includes rotation 0 bootstrap)", totalRotations),
    counter("tip_committee_rotation_proposals_total", "Total COMMITTEE_ROTATION txs the bullshark proposer has attempted to submit (regardless of downstream success)", proposals),
    counter("tip_committee_rotation_committed_total", "Total rotation events that landed in committee_history (excludes the genesis bootstrap row)", committedTotal),
    counter("tip_committee_rotation_failures_total", "Genuine COMMITTEE_ROTATION rejections at commit-handler (insufficient sigs, gap, payload mismatch); benign re-broadcast duplicates (already-applied / non-monotonic) are excluded.", failuresTotal),
    counter("tip_snapshot_chain_walk_failures_total", "Snapshot imports rejected because the rotation chain failed cryptographic verification (synthetic-snapshot attack class)", chainWalkFailures),
    // Snapshot install progress + size (#94). last_install_* describe the most
    // recent completed install; install_in_progress + the *_rows/_bytes gauges
    // let operators watch a running install live.
    counter("tip_snapshot_installs_completed_total", "Snapshot installs that completed successfully", (s.snapshotHandler?.metrics?.installs_completed) || 0),
    gauge("tip_snapshot_last_install_bytes", "Download size in bytes of the most recently completed snapshot install", (s.snapshotHandler?.metrics?.last_install_bytes) || 0),
    counter("tip_snapshot_serves_completed_total", "Snapshots this node finished serving to joiners", (s.snapshotHandler?.metrics?.serves_completed) || 0),
    gauge("tip_snapshot_last_serve_bytes", "Wire size in bytes of the most recent snapshot this node served , what a fresh joiner downloads", (s.snapshotHandler?.metrics?.last_serve_bytes) || 0),
    gauge("tip_snapshot_last_serve_rows", "Row count of the most recent snapshot this node served", (s.snapshotHandler?.metrics?.last_serve_rows) || 0),
    gauge("tip_snapshot_last_install_rows", "Row count of the most recently completed snapshot install", (s.snapshotHandler?.metrics?.last_install_rows) || 0),
    gauge("tip_snapshot_install_in_progress_bytes", "Bytes streamed so far by an IN-FLIGHT snapshot install (0 when idle) , watch this climb to see a large rejoin progressing", (s.snapshotHandler?.metrics?.install_in_progress_bytes) || 0),
    gauge("tip_snapshot_install_in_progress_rows", "Rows installed so far by an IN-FLIGHT snapshot install (0 when idle)", (s.snapshotHandler?.metrics?.install_in_progress_rows) || 0),
    gauge("tip_snapshot_install_in_progress", "1 while a snapshot is currently installing; 0 when idle", s.snapshotHandler?.install ? 1 : 0),
    gauge("tip_snapshot_install_progress_rows", "Rows installed so far in the in-progress snapshot install; 0 when idle", (s.snapshotHandler?.install?.installed) || 0),
    gauge("tip_snapshot_install_total_rows", "Total rows to install in the in-progress snapshot; 0 when idle", (s.snapshotHandler?.install?.total) || 0),
    gauge("tip_snapshot_install_percent", "In-flight snapshot install progress (rows received / rows announced, capped at 99 until the install commits); 0 when idle", (s.snapshotHandler?.install?.percent) || 0),
    gauge("tip_snapshot_install_bytes", "Download size in bytes of the in-progress snapshot install; 0 when idle", (s.snapshotHandler?.install?.bytes) || 0),
    ...participationLines,
  ].join("\n");
}

/**
 * Consensus quality: the at-a-glance "is this node healthy and is the
 * federation fragile" signals, derived from existing stats:
 *   quorum_margin       active participants beyond quorum. 0 = at the edge,
 *                       any single drop halts. The core fragility number.
 *   connectivity_complete  1 if this node is connected to every other active
 *                       committee member (authorized peers >= active-1).
 *   heartbeat_suspect_peers  peers this node currently can't reach (>= the
 *                       suspect threshold of consecutive misses). The trigger
 *                       for the anti-entropy reconciliation storm.
 */
function consensusQualitySection(s, network) {
  const n = s.narwhal || {};
  const active = Number(n.activeParticipants || 0);
  const quorum = Number(n.quorum || 0);
  const authorized = network?.current?.peerCount?.() ?? 0;
  const expectedPeers = Math.max(0, active - 1);

  let suspect = 0, withMisses = 0, tracked = 0;
  // heartbeat.peerStates() returns a plain object (peerId -> {consecutiveMisses, tipNodeId}).
  const peers = s.heartbeat?.peers;
  // Per-peer directed edge. A heartbeat pong rides the prober's inbound stream,
  // so a node with a broken OUTBOUND dial keeps answering probes (column stays 0)
  // while its own probes all fail (row goes high): all-high row + all-zero column
  // = that node can receive but not send. All-high row AND column = can't receive.
  const peerLines = [];
  if (peers && typeof peers === "object") {
    peerLines.push("# HELP tip_heartbeat_peer_consecutive_misses Consecutive heartbeat misses from this node to a peer (0 = healthy round-trip). As a node x peer matrix, an all-high row with an all-zero column = that node can receive but not send.");
    peerLines.push("# TYPE tip_heartbeat_peer_consecutive_misses gauge");
    for (const [peerId, ps] of Object.entries(peers)) {
      tracked++;
      const m = (ps && ps.consecutiveMisses) || 0;
      if (m > 0) withMisses++;
      if (m >= CONSENSUS.HEARTBEAT_SUSPECT_MISSES) suspect++;
      const peer = String((ps && ps.tipNodeId) || peerId).slice(-12);
      peerLines.push(line("tip_heartbeat_peer_consecutive_misses", m, { peer }));
    }
  }

  return [
    gauge("tip_consensus_quorum_margin", "Active participants beyond quorum (active - quorum). 0 = at the edge; any single drop halts the federation.", active - quorum),
    gauge("tip_consensus_expected_peers", "Peers this node should be connected to for full mesh (active committee - 1).", expectedPeers),
    gauge("tip_network_connectivity_complete", "1 if authorized peers >= expected (connected to every active committee member); 0 if degraded.", authorized >= expectedPeers ? 1 : 0),
    gauge("tip_heartbeat_tracked_peers", "Peers tracked by the heartbeat liveness manager.", tracked),
    gauge("tip_heartbeat_peers_with_misses", "Peers with >=1 consecutive heartbeat miss (early churn signal).", withMisses),
    gauge("tip_heartbeat_suspect_peers", "Peers at/over the suspect threshold of consecutive misses; each triggers anti-entropy reconciliation. Sustained >0 = the jitter feedback loop is active.", suspect),
    ...peerLines,
  ].join("\n");
}

function antiEntropySection(s) {
  const ae = s.antiEntropy || {};
  const aem = ae.metrics || {};
  return [
    gauge("tip_antientropy_last_status_size", "Peers currently tracked in the anti-entropy status cache", ae.last_status_size),
    counter("tip_antientropy_loops_run_total", "Completed anti-entropy reconciliation cycles", aem.loops_run),
    counter("tip_antientropy_checks_total", "Per-peer checks attempted across all cycles", aem.checks_total),
    counter("tip_antientropy_peers_queried_total", "Sync-status RPCs issued to peers", aem.peers_queried),
    counter("tip_antientropy_peer_rpc_failures_total", "Sync-status RPCs that failed (open/send/decode)", aem.peer_rpc_failures),
    counter("tip_antientropy_peer_rpc_timeouts_total", "Sync-status RPCs that timed out", aem.peer_rpc_timeouts),
    counter("tip_antientropy_peer_identity_mismatch_total", "Peer claimed different node_id than authorized (spoofing guard)", aem.peer_identity_mismatch),
    counter("tip_antientropy_peer_unauthorized_query_total", "queryPeer rejected — peer missing from authorized map", aem.peer_unauthorized_query),
    counter("tip_antientropy_peer_unauthorized_inbound_total", "Incoming sync-status from unauthorized peer rejected", aem.peer_unauthorized_inbound),
    counter("tip_antientropy_gaps_pulled_total", "Times self-was-behind triggered a cert gap pull", aem.gaps_pulled),
    // The byzantine-fork canary. Alertmanager rule:
    //   rate(tip_consensus_divergence_total[5m]) > 0
    counter(
      "tip_consensus_divergence_total",
      "BYZANTINE EVENT: equal committed_round but different state_merkle_root across peers. Should always be 0; any increase requires immediate ops attention.",
      aem.consensus_divergence_total,
    ),
  ].join("\n");
}

function merkleRootSection(s) {
  if (!s.merkleRoot && !s.stateMerkleRoot) return "";
  // Info-style metrics: value is always 1; the hex root is the label.
  // Cardinality is bounded — old roots are forgotten when new ones emit.
  const out = [];
  if (s.merkleRoot) {
    out.push(`# HELP tip_cert_merkle_root_info Current certificate-DAG Merkle root (hex, short). Advisory sync probe; expected to differ across nodes at the frontier/GC edges.`);
    out.push(`# TYPE tip_cert_merkle_root_info gauge`);
    out.push(line("tip_cert_merkle_root_info", 1, { root: String(s.merkleRoot).slice(0, 16) }));
  }
  if (s.stateMerkleRoot) {
    out.push(`# HELP tip_state_merkle_root_info Latest committed (2f+1-signed) state_merkle_root (hex, short). Consensus-critical: must match across nodes at the same committed round.`);
    out.push(`# TYPE tip_state_merkle_root_info gauge`);
    out.push(line("tip_state_merkle_root_info", 1, { root: String(s.stateMerkleRoot).slice(0, 16) }));
  }
  return out.join("\n");
}

/**
 * Halt gate is split into TWO metrics so the gauge stays a single label-free
 * time series (no churn when the reason changes between scrapes), and the
 * reason rides on a separate info metric. Standard Prometheus pattern.
 */
function haltSection(consensus) {
  const cons = consensus?.current;
  const lines = [];

  let halted = true;
  let reason = "consensus_not_running";
  let staleMs = null;

  if (cons && typeof cons.isConsensusHalted === "function") {
    try {
      const halt = cons.isConsensusHalted();
      halted = !!halt.halted;
      reason = halted ? (halt.reason || "unknown") : "ok";
      staleMs = halt.staleMs;
    } catch { /* keep defaults */ }
  }

  lines.push(gauge(
    "tip_consensus_halted",
    "1 if halt-gate is tripping (sub-quorum, stale rounds); 0 if healthy. 503 on /v1/* writes when this is 1.",
    halted ? 1 : 0,
  ));
  lines.push(`# HELP tip_consensus_halt_reason Current halt reason as a label. Always emits value 1; value carries no meaning, the reason label does.`);
  lines.push(`# TYPE tip_consensus_halt_reason gauge`);
  lines.push(line("tip_consensus_halt_reason", 1, { reason }));
  if (staleMs != null) {
    lines.push(gauge("tip_consensus_stale_ms", "Milliseconds since the last Narwhal round advance", staleMs));
  }
  return lines.join("\n");
}

// ── Post-process: stamp every row with the running node's identity ───────

const _METRIC_LINE = /^([a-zA-Z_][a-zA-Z0-9_]*)(\{[^}]*\})?\s+(.+)$/;
const _HAS_NODE_LBL = /(^|,)\s*node="/;

/**
 * Append `node="<emitter id>"` to every metric row so dashboards can group
 * by real identity. Comment / blank rows are left alone. Rows whose label
 * set already includes `node="..."` are also left alone (registry rows
 * carry the REGISTERED identity, not the emitter's).
 *
 * `_block` produces multi-line entries (HELP + TYPE + metric joined by \n)
 * so we flatten to per-line first; otherwise the regex would only see the
 * first line of each entry (always a # HELP comment) and skip everything.
 */
function injectNodeLabel(body, nodeId) {
  const flat = body.split("\n");
  for (let i = 0; i < flat.length; i++) {
    const m = flat[i].match(_METRIC_LINE);
    if (!m) continue;
    const [, name, labelStr, rest] = m;
    const inner = labelStr ? labelStr.slice(1, -1) : "";
    if (_HAS_NODE_LBL.test(inner)) continue;
    flat[i] = `${name}{${inner}${inner ? "," : ""}node="${nodeId}"} ${rest}`;
  }
  return flat.join("\n");
}

// ── Public API ────────────────────────────────────────────────────────────

// Text near-duplicate lookups per LSH scheme: "answer" serves requests, "shadow" is only measured.
function textLshSection(dag) {
  const schemes = textIndex.ingestSchemes().map((scheme) => ({ scheme, st: textIndex.status(dag, scheme) }));
  // One HELP/TYPE per family, then a line per scheme: a repeated TYPE breaks the scrape.
  const out = [
    "# HELP tip_text_lsh_index_complete 1 when this text LSH index is complete and may answer, 0 while it builds",
    "# TYPE tip_text_lsh_index_complete gauge",
    ...schemes.map(({ scheme, st }) => line("tip_text_lsh_index_complete", st && st.state === textIndex.STATE.COMPLETE ? 1 : 0, { scheme })),
    "# HELP tip_text_lsh_index_texts Texts in this LSH index as of its last build or rebuild batch",
    "# TYPE tip_text_lsh_index_texts gauge",
    ...schemes.map(({ scheme, st }) => line("tip_text_lsh_index_texts", (st && st.texts) || 0, { scheme })),
  ];
  const snap = textIndex.statsSnapshot();
  if (!snap.series.length) return out.join("\n");
  const labels = (s) => ({ scheme: s.scheme, role: s.role });
  out.push(histogram("tip_text_lsh_lookup_ms", "One text near-duplicate lookup, candidate search plus verification (ms)", snap.msBuckets,
    snap.series.map((s) => ({ labels: labels(s), counts: s.ms.counts, sum: s.ms.sum, count: s.lookups }))));
  out.push(histogram("tip_text_lsh_candidates", "Indexed texts verified by one text near-duplicate lookup", snap.candidateBuckets,
    snap.series.map((s) => ({ labels: labels(s), counts: s.candidates.counts, sum: s.candidates.sum, count: s.lookups }))));
  out.push("# HELP tip_text_lsh_matches_total Near-duplicate texts found at or above the flag threshold");
  out.push("# TYPE tip_text_lsh_matches_total counter");
  for (const s of snap.series) out.push(line("tip_text_lsh_matches_total", s.matches, labels(s)));
  return out.join("\n");
}

// Public lookups served since start, one series per type. Owners and API keys
// stay out of the labels (unbounded); GET /metrics/lookups serves those.
function lookupSection(meter) {
  if (!meter || typeof meter.totalsSinceStart !== "function") return null;
  const name = "tip_lookups_total";
  const out = [
    `# HELP ${name} Public lookups served since start, by type (tipid, ctid, similar, history, content_lookup)`,
    `# TYPE ${name} counter`,
  ];
  const totals = meter.totalsSinceStart();
  for (const type of Object.keys(totals)) out.push(line(name, totals[type], { type }));
  return out.join("\n");
}

function createMetricsService({ dag, config, consensus, network, lookupMeter = null }) {
  /**
   * Build the full Prometheus exposition body.
   * Always returns a string (never throws — failures inside any section
   * fall back to zero-value metrics so scrapers always succeed).
   */
  function buildBody() {
    const sections = [];
    sections.push(processSection(config));
    sections.push(eventLoopSection());
    const peBlock = processErrorSection();
    if (peBlock) sections.push(peBlock);
    sections.push(dagSection(dag));
    sections.push(registrySection(dag));
    sections.push(textLshSection(dag));

    const networkBlock = networkSection(network, dag);
    if (networkBlock) sections.push(networkBlock);

    const cons = consensus?.current;
    if (cons && typeof cons.stats === "function") {
      const stats = cons.stats();
      sections.push(narwhalSection(stats));
      sections.push(bullsharkSection(stats));
      sections.push(consensusQualitySection(stats, network));
      sections.push(mempoolSection(stats));
      sections.push(antiEntropySection(stats));
      sections.push(committeeSection(stats, dag));   // §4 + #34
      const arrivalBlock = certArrivalSection(stats);
      if (arrivalBlock) sections.push(arrivalBlock);
      const rttBlock = peerRttSection(stats);
      if (rttBlock) sections.push(rttBlock);
      const merkleBlock = merkleRootSection(stats);
      if (merkleBlock) sections.push(merkleBlock);
    }

    sections.push(haltSection(consensus));

    const lookupBlock = lookupSection(lookupMeter);
    if (lookupBlock) sections.push(lookupBlock);

    const nodeId = config.nodeRegisteredId || config.nodeId || "unknown";
    const body = injectNodeLabel(sections.join("\n"), nodeId);

    // Prometheus format requires a trailing newline after the last row.
    return body + "\n";
  }

  return { buildBody };
}

module.exports = { createMetricsService };
