/**
 * @file @tip-protocol/node/src/consensus/backfill.js
 * @description Restart back-fill. A node that was down for a few seconds
 * misses the certificates made meanwhile; later certificates that name them
 * as parents are parked, and an anchor whose history reaches them waits.
 * Nothing used to fetch them, so the node skipped that anchor for good.
 *
 * Every BACKFILL_INTERVAL_MS, if a certificate has been parked for a missing
 * parent longer than BACKFILL_AFTER_MS, or an anchor waits for missing
 * certificates, the node asks one peer (rotating) for its certificates from
 * just below the gap with the ordinary catch-up sync request (every pulled
 * certificate passes the shared certificate check), then re-checks the parked
 * certificates and the parked anchor. No new message type, no rule change.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { BACKFILL_AFTER_MS, BACKFILL_INTERVAL_MS, BACKFILL_SLOW_MS } = require("../../../shared/constants");

/**
 * @param {Object}   deps
 * @param {Object}   deps.narwhal      { oldestPendingCert, recheckPendingCerts, joinState }
 * @param {Object}   deps.bullshark    { parkedAnchorGap, recheckParkedAnchor }
 * @param {Function} deps.syncFromPeer (peerId, { fromRound }) => Promise<{ imported }>
 * @param {Function} deps.peers        () => libp2p peer ids of connected, authorized peers
 * @param {Object}   deps.log
 */
function createBackfill({ narwhal, bullshark, syncFromPeer, peers, log, afterMs = BACKFILL_AFTER_MS, intervalMs = BACKFILL_INTERVAL_MS, slowMs = BACKFILL_SLOW_MS }) {
  const _metrics = { backfill_runs: 0, backfill_imported: 0, backfill_failures: 0, backfill_resolved: 0 };
  let _timer = null;
  let _pull = null;                                 // the pull that keeps the next one waiting
  const _asked = new Set();                         // peers with a pull still open: one each
  let _rr = 0;

  /** The lowest round of a gap that has waited long enough, or null. */
  function _gapRound() {
    const rounds = [];
    const p = narwhal && typeof narwhal.oldestPendingCert === "function" ? narwhal.oldestPendingCert() : null;
    if (p && p.ageMs >= afterMs) rounds.push(p.round - 1);
    const a = bullshark && typeof bullshark.parkedAnchorGap === "function" ? bullshark.parkedAnchorGap() : null;
    if (a && a.ageMs >= afterMs) rounds.push(a.round);
    return rounds.length ? Math.min(...rounds) : null;
  }

  function _recheck() {
    let n = 0;
    try { if (narwhal && typeof narwhal.recheckPendingCerts === "function") n += narwhal.recheckPendingCerts(); } catch { /* ignore */ }
    try { if (bullshark && typeof bullshark.recheckParkedAnchor === "function" && bullshark.recheckParkedAnchor()) n += 1; } catch { /* ignore */ }
    return n;
  }

  /** One pass. Returns { pulled, fromRound, peer } or null when nothing to do. */
  async function tick() {
    if (_pull) return null;
    const ready = !narwhal || typeof narwhal.joinState !== "function" || narwhal.joinState() === "ready";
    if (!ready) return null;
    // Something may already have landed through gossip or sync.
    const early = _recheck();
    if (early > 0) _metrics.backfill_resolved += early;
    const gap = _gapRound();
    if (gap == null) return null;
    const list = ((typeof peers === "function" ? peers() : []) || []).filter((p) => !_asked.has(p));
    if (list.length === 0) return null;
    const peer = list[_rr++ % list.length];
    const fromRound = Math.max(1, gap - 1);
    // A peer that answers a few bytes at a time never stalls, so its pull can
    // stay open without end. It goes on, but after slowMs another peer is asked.
    const mine = _pull = {};
    _asked.add(peer);
    const slow = setTimeout(() => { if (_pull === mine) _pull = null; }, slowMs);
    if (typeof slow.unref === "function") slow.unref();
    _metrics.backfill_runs++;
    try {
      const r = await syncFromPeer(peer, { fromRound });
      const imported = Number(r && r.imported) || 0;
      _metrics.backfill_imported += imported;
      const resolved = _recheck();
      _metrics.backfill_resolved += resolved;
      log.info(`Back-fill: pulled ${imported} certificate(s) from round ${fromRound} via ${String(peer).slice(0, 12)}, unblocked ${resolved}`);
      return { pulled: imported, fromRound, peer };
    } catch (err) {
      _metrics.backfill_failures++;
      log.warn(`Back-fill from ${String(peer).slice(0, 12)} at round ${fromRound} failed: ${err.message}`);
      return null;
    } finally {
      clearTimeout(slow);
      _asked.delete(peer);
      if (_pull === mine) _pull = null;
    }
  }

  function start() {
    if (_timer) return;
    _timer = setInterval(() => { tick().catch(() => { }); }, intervalMs);
    if (typeof _timer.unref === "function") _timer.unref();
  }
  function stop() { if (_timer) clearInterval(_timer); _timer = null; }
  function stats() { return { ..._metrics }; }

  return { start, stop, tick, stats };
}

module.exports = { createBackfill };
