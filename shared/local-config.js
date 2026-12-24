"use strict";

// Tier-3 local tunables — timing, capacity, retry knobs that do NOT feed into
// genesis_hash. Nodes may differ on these values without breaking consensus.
// Each env var overrides the protocol default for that node only.
//
// Defaults are the exact values that were removed from GENESIS_PAYLOAD.
// Changing a default here requires a code release, not a coordinated restart.

function _num(envVar, def) {
  const raw = process.env[envVar];
  if (raw === undefined || raw === "") return def;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`${envVar} must be a non-negative finite number, got: ${JSON.stringify(raw)}`);
  }
  return n;
}

const LOCAL_CONFIG = Object.freeze({
  // Timing
  ROUND_TIMEOUT_MS:                    _num("TIP_ROUND_TIMEOUT_MS",                    2000),
  BATCH_WAIT_MS:                       _num("TIP_BATCH_WAIT_MS",                       500),
  // From the deterministic-commit activation a batch names its parents when it
  // is made. It waits up to this long for the previous-round certificate of a
  // committee member that is still producing (its certificate two rounds back
  // is stored), so a node a little behind is not left out of every parent
  // set. Liveness only: the parents travel in the batch and its certificate.
  PARENT_WAIT_MS:                      _num("TIP_PARENT_WAIT_MS",                      2000),
  CONSENSUS_SUMMARY_INTERVAL_MS:       _num("TIP_CONSENSUS_SUMMARY_INTERVAL_MS",       60000),
  ANTI_ENTROPY_INTERVAL_MS:            _num("TIP_ANTI_ENTROPY_INTERVAL_MS",            4000),
  // 2s was a LAN assumption: a probe reply rides the peer's egress queue, tens of seconds on a bloated link.
  ANTI_ENTROPY_PEER_TIMEOUT_MS:        _num("TIP_ANTI_ENTROPY_PEER_TIMEOUT_MS",        10000),
  // libp2p bounds every stream negotiation with its own timer (default 10s), combined with the caller's signal.
  STREAM_NEGOTIATION_TIMEOUT_MS:       _num("TIP_STREAM_NEGOTIATION_TIMEOUT_MS",       60000),
  // Cert retention floor in rounds. gc_depth (genesis, 500) was sized for 2s rounds; at 0.4s
  // it covers 3.4 min. 4500 rounds is ~30 min today: revisit when the round time changes.
  CERT_RETENTION_MIN_ROUNDS:           _num("TIP_CERT_RETENTION_MIN_ROUNDS",           4500),
  SYNC_RETRY_BASE_MS:                  _num("TIP_SYNC_RETRY_BASE_MS",                  1000),
  SNAPSHOT_BUSY_RETRY_MS:              _num("TIP_SNAPSHOT_BUSY_RETRY_MS",              5000),
  ACK_STREAM_TIMEOUT_MS:               _num("TIP_ACK_STREAM_TIMEOUT_MS",               3000),
  SYNC_DIVERGENCE_GRACE_MS:            _num("TIP_SYNC_DIVERGENCE_GRACE_MS",            30000),
  // A non-ready node still disagreeing with ready peers at the same committed round
  // after this long is divergent, not mid-replay (longer than the 60 s anchor defer).
  SELF_SYNC_DIVERGENCE_GRACE_MS:       _num("TIP_SELF_SYNC_DIVERGENCE_GRACE_MS",       300000),
  FRONTIER_RECONCILE_LOOKBACK_ROUNDS:  _num("TIP_FRONTIER_RECONCILE_LOOKBACK_ROUNDS",  200),
  ROTATION_COORD_REBROADCAST_INTERVAL_MS: _num("TIP_ROTATION_COORD_REBROADCAST_INTERVAL_MS", 1500),
  ROTATION_REPAIR_TIMEOUT_MS:          _num("TIP_ROTATION_REPAIR_TIMEOUT_MS",          5000),
  ROTATION_REPAIR_MAX_RESPONSE_BYTES:  _num("TIP_ROTATION_REPAIR_MAX_RESPONSE_BYTES",  1048576),
  CHANNEL_HEAL_FAIL_THRESHOLD:         _num("TIP_CHANNEL_HEAL_FAIL_THRESHOLD",         5),
  CHANNEL_HEAL_COOLDOWN_MS:            _num("TIP_CHANNEL_HEAL_COOLDOWN_MS",            30000),
  GOSSIP_MAX_OUTBOUND_BUFFER_BYTES:    _num("TIP_GOSSIP_MAX_OUTBOUND_BUFFER_BYTES",    8388608),
  GOSSIP_BACKLOG_DISCONNECT_STRIKES:   _num("TIP_GOSSIP_BACKLOG_DISCONNECT_STRIKES",   2),
  HANDSHAKE_TIMEOUT_MS:                _num("TIP_HANDSHAKE_TIMEOUT_MS",                10000),
  HANDSHAKE_REHANDSHAKE_INTERVAL_MS:  _num("TIP_HANDSHAKE_REHANDSHAKE_INTERVAL_MS",  20000),
  HANDSHAKE_REAUTH_GRACE_MS:          _num("TIP_HANDSHAKE_REAUTH_GRACE_MS",          15000),
  CONNECTION_MONITOR_PING_TIMEOUT_FLOOR_MS: _num("TIP_CONNECTION_MONITOR_PING_TIMEOUT_FLOOR_MS", 20000),
  SYNC_TOTAL_TIMEOUT_MS:               _num("TIP_SYNC_TOTAL_TIMEOUT_MS",               30000),
  MAX_ROUND_DURATION_MS:               _num("TIP_MAX_ROUND_DURATION_MS",               300000),

  // Capacity and limits
  MEMPOOL_MAX_SIZE:                    _num("TIP_MEMPOOL_MAX_SIZE",                    10000),
  // Front door 503s when the oldest un-written tx waited this long (memory ahead
  // of disk). Machine-dependent; keep well under DB_WRITE_STALL_FAIL_STOP_MS.
  DB_WRITE_BACKPRESSURE_MS:            _num("TIP_DB_WRITE_BACKPRESSURE_MS",            10000),
  // Persistence fail-stop window. 60s false-fired under sustained DB lag (mirror
  // legitimately ahead of disk, not a wedge); machine-dependent.
  DB_WRITE_STALL_FAIL_STOP_MS:         _num("TIP_DB_WRITE_STALL_FAIL_STOP_MS",         180000),
  DB_WATCHDOG_TICK_MS:                 _num("TIP_DB_WATCHDOG_TICK_MS",                 5000),
  DB_PARITY_PROBE_INTERVAL_MS:         _num("TIP_DB_PARITY_PROBE_INTERVAL_MS",         60000),
  MEMPOOL_TX_TTL_SECONDS:              _num("TIP_MEMPOOL_TX_TTL_SECONDS",              300),
  SYNC_BATCH_SIZE:                     _num("TIP_SYNC_BATCH_SIZE",                     100),
  // Lag within this many rounds heals via gossip + AE; only a larger gap (a real
  // joiner) warrants the heavy enterSyncMode path.
  SYNC_FROM_PEER_TOLERANCE_ROUNDS:     _num("TIP_SYNC_FROM_PEER_TOLERANCE_ROUNDS",     20),
  ORDERED_HASH_CACHE_SIZE:             _num("TIP_ORDERED_HASH_CACHE_SIZE",             10000),
  MAX_MSGS_PER_PEER_PER_SEC:           _num("TIP_MAX_MSGS_PER_PEER_PER_SEC",           100),
  SYNC_MAX_RESPONSE_BYTES:             _num("TIP_SYNC_MAX_RESPONSE_BYTES",             1073741824),

  // Retries
  SYNC_MAX_RETRIES:                    _num("TIP_SYNC_MAX_RETRIES",                    5),
  HANDSHAKE_MAX_RETRIES:               _num("TIP_HANDSHAKE_MAX_RETRIES",               3),
  GC_INTERVAL_COMMITS:                 _num("TIP_GC_INTERVAL_COMMITS",                 10),
  SNAPSHOT_BUSY_RETRY_ATTEMPTS:        _num("TIP_SNAPSHOT_BUSY_RETRY_ATTEMPTS",        1),
});

module.exports = LOCAL_CONFIG;
