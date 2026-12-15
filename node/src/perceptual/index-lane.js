"use strict";

const { performance } = require("perf_hooks");
const { SITE_INGEST, INDEX_LANE } = require("../../../shared/constants");

// The node's one ordered write queue is busy: off-DAG index writes wait so commits never queue behind them.
function writesBehind(dag) {
  if (dag.isPersistenceOverloaded?.()) return true;
  const st = dag.persistenceStats?.();
  return !!st && (st.queue_depth > SITE_INGEST.MAX_QUEUED_WRITES || st.oldest_pending_ms > SITE_INGEST.MAX_OLDEST_WRITE_MS);
}

const _sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Registrations' fingerprint rows, one registration at a time, each once the write queue has room.
// A burst of big pages delays similar search for them instead of tripping the 503 guard.
function createIndexLane({ dag, log }) {
  const queue = [];
  let draining = false;

  function enqueue(ctid, write) {
    queue.push({ ctid, write });
    if (!draining) _drain();
  }

  async function _drain() {
    draining = true;
    while (queue.length) {
      const { ctid, write } = queue.shift();
      const deadline = performance.now() + INDEX_LANE.MAX_WAIT_MS;
      while (queue.length < INDEX_LANE.MAX_PENDING && performance.now() < deadline && writesBehind(dag)) {
        await _sleep(SITE_INGEST.WRITE_WAIT_MS);
      }
      try {
        await write();
        await dag.flush?.();
      } catch (err) {
        log.warn(`perceptual ingest failed for ${ctid}: ${err.message || err}`);
      }
    }
    draining = false;
  }

  return { enqueue, pending: () => queue.length };
}

module.exports = { createIndexLane, writesBehind };
