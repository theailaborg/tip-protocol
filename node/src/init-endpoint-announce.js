/**
 * @file @tip-protocol/node/src/init-endpoint-announce.js
 * @description Keeps this node's on-chain api_endpoint equal to
 * TIP_API_ENDPOINT. Mirrors the init-prescan-worker pattern: owns the
 * startup orchestration for one subsystem so index.js stays terse.
 *
 * Waits until the node is ready (a joining node is still installing its
 * snapshot for minutes after boot, and its nodes row is not there yet), then
 * emits NODE_ENDPOINT_UPDATED via the governance service whenever the row
 * disagrees. The governance service probe-verifies that the URL answers
 * /health as this very node before publishing. Each attempt that does not
 * announce logs why, and attempts repeat with backoff
 * (ENDPOINT_ANNOUNCE_RETRY_FIRST_MS doubling to ENDPOINT_ANNOUNCE_RETRY_MAX_MS)
 * until the chain shows the configured endpoint, then stop (#350).
 *
 * POST /v1/node/endpoint/announce still forces an announce at once.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { log } = require("./logger");
const {
  ENDPOINT_ANNOUNCE_RETRY_FIRST_MS,
  ENDPOINT_ANNOUNCE_RETRY_MAX_MS,
} = require("../../shared/constants");

const ANNOUNCE_DELAY_MS = 15_000;

/**
 * @param {Object} deps
 * @param {Object} deps.dag                 DAG facade.
 * @param {Object} deps.config              Node config (apiEndpoint + nodeRegisteredId).
 * @param {Object} deps.governanceService   createGovernanceService() instance.
 * @param {Function} [deps.isReady]         () => true once the node's join state is ready.
 * @param {number} [deps.firstDelayMs]      first check after boot (tests).
 * @param {number} [deps.retryFirstMs]      first retry delay (tests).
 * @param {number} [deps.retryMaxMs]        retry delay cap (tests).
 * @returns {{ stop: () => void, done: () => boolean }}
 */
function initEndpointAnnounce({
  dag, config, governanceService,
  isReady = () => true,
  firstDelayMs = ANNOUNCE_DELAY_MS,
  retryFirstMs = ENDPOINT_ANNOUNCE_RETRY_FIRST_MS,
  retryMaxMs = ENDPOINT_ANNOUNCE_RETRY_MAX_MS,
}) {
  const noop = { stop() { /* */ }, done: () => true };

  if (!config.apiEndpoint || !config.nodeRegisteredId) return noop;

  let timer = null;
  let stopped = false;
  let matched = false;
  let nextDelay = retryFirstMs;
  let lastReason = "";

  function _schedule(ms) {
    if (stopped || matched) return;
    timer = setTimeout(_reconcile, ms);
    if (typeof timer.unref === "function") timer.unref();
  }

  function _retry(reason, level = "info") {
    // Say why once per distinct reason, so a long wait does not flood the log.
    if (reason !== lastReason) {
      log[level](`api_endpoint not announced yet: ${reason}; checking again in ${Math.round(nextDelay / 1000)} s`);
      lastReason = reason;
    }
    _schedule(nextDelay);
    nextDelay = Math.min(nextDelay * 2, retryMaxMs);
  }

  async function _reconcile() {
    timer = null;
    if (stopped || matched) return;
    if (!isReady()) return _retry("the node is not ready yet (joining or catching up)");
    let row = null;
    try { row = dag.getNode(config.nodeRegisteredId); } catch { row = null; }
    if (!row) return _retry("this node's registry row has not synced yet");
    if ((row.api_endpoint || null) === config.apiEndpoint) {
      matched = true;
      if (lastReason) log.notice(`api_endpoint on chain matches TIP_API_ENDPOINT (${config.apiEndpoint})`);
      return;
    }
    try {
      const out = await governanceService.announceConfiguredEndpoint();
      log.notice(`api_endpoint announced on chain: ${out.api_endpoint} (${out.confirmation})`);
      // Check again later: stop only once the committed row shows it.
      lastReason = "";
      _retry("waiting for the announcement to commit");
    } catch (err) {
      _retry(`announce failed (${err?.error || err?.message || err})`, "warn");
    }
  }

  _schedule(firstDelayMs);

  return {
    stop() { stopped = true; if (timer) clearTimeout(timer); timer = null; },
    done: () => matched,
  };
}

module.exports = { initEndpointAnnounce };
