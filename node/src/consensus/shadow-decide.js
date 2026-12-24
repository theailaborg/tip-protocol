/**
 * @file @tip-protocol/node/src/consensus/shadow-decide.js
 * @description Read-only shadow of the next commit rule. It never orders,
 * writes or sends anything; it records which anchor it would commit for each
 * wave so operators can (1) compare its decisions across nodes, which must be
 * identical, and (2) see how often today's rule decides differently.
 *
 * Rule (Bullshark with general thresholds):
 *   - wave w: propose round r = 2w + 1, vote round r + 1; leader is
 *     committee(r)[w mod n]; the anchor is the leader's certificate at r.
 *   - Q = smallest q with 2q - n > f, f = floor((n - 1) / 3); V = n - Q + 1.
 *     (n = 6: Q = 4, V = 3. n = 7: Q = 5, V = 3.)
 *   - Direct commit: at least V distinct committee members' vote-round
 *     certificates name the anchor as a parent.
 *   - When an anchor commits directly, walk back over the waves since the last
 *     committed one, newest first: an earlier anchor commits when the anchor
 *     chosen above it has a path to it; otherwise that wave is skipped. The
 *     committed anchors are emitted oldest first.
 *   - A wave is decided only from a complete view: if a certificate needed for
 *     a path check is missing, the decision waits (UNDECIDED), nothing times
 *     out into a decision.
 *
 * Decisions above the oldest wave a node ever evaluated depend only on the
 * certificates, never on arrival order, so every node that holds the same
 * certificates reports the same decisions.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { shake256 } = require("../../../shared/crypto");

const SHADOW_DECISIONS_KEPT = 4096;        // waves remembered for comparison
const SHADOW_WALK_MAX_CERTS = 20000;       // bound on one path search
const SHADOW_MAX_WALK_WAVES = 500;         // furthest walk back after a stall

const { thresholds } = require("../../../shared/quorum");

const waveOfRound = (r) => Math.floor((r - 1) / 2);
const proposeRoundOf = (w) => 2 * w + 1;

/**
 * @param {Object}   opts
 * @param {Function} opts.getCertificate          (hash) => cert | null
 * @param {Function} opts.getCertificateByAuthorRound (author, round) => cert | null
 * @param {Function} opts.getCertificatesByRound  (round) => cert[]
 * @param {Function} opts.committeeAt             (round) => sorted node ids
 * @param {number}   [opts.decisionsKept]
 * @param {Function} [opts.onError]               (err, uptoVoteRound) => void, a decision that threw
 */
function createShadowDecider({
  getCertificate, getCertificateByAuthorRound, getCertificatesByRound, committeeAt,
  decisionsKept = SHADOW_DECISIONS_KEPT,
  // Live use (deterministic commit) sets these; the shadow leaves them unset.
  floorWave = null,              // never decide below this wave (W*)
  lastCommittedWave = -1,        // resume point (persisted cursor)
  canDecide = null,              // (wave) => false while the node cannot know wave's committee yet
  requireParentQuorum = false,   // an anchor needs >= Q committee parents from round r - 1
  // Count votes and V on the vote round's committee (live use). A rotation
  // takes effect on a vote round, so the propose round's committee can
  // differ there; the safety argument (any V-set meets any Q-set of parents
  // of a later certificate) needs both sets drawn from the same committee.
  // Or (wave) => boolean, per wave.
  votesAtVoteRound = false,
  maxWalkWaves = null,           // null: the shadow's stall bound; live use passes Infinity
  // (anchorHash, wave) => true when committing this anchor's chain changes no
  // committee the decision reads (live use): lets the rule decide past
  // canDecide's window when nothing inside it can commit, instead of waiting
  // for ever. { voidRotations: [txId] }: it does once those records are refused.
  extendWindow = null,
  onError = null,
  // (hash, round) for each parent a wait is for; round is the one it can be at.
  onMissing = null,
}) {
  // wave -> { anchor: hash | null, leader, direct: boolean }
  const _decisions = new Map();
  let _lastCommittedWave = Number.isSafeInteger(lastCommittedWave) ? lastCommittedWave : -1;
  let _floorWave = floorWave;    // oldest wave this instance evaluates
  const _missing = (hash, child) => { if (onMissing) onMissing(hash, child.round - 1); };
  const _maxWalk = maxWalkWaves == null ? SHADOW_MAX_WALK_WAVES : maxWalkWaves;
  const _metrics = {
    shadow_direct_commits: 0,
    shadow_linked_commits: 0,
    shadow_skipped_waves: 0,
    shadow_undecided_waits: 0,
    shadow_errors: 0,
    shadow_floor_resets: 0,
    shadow_committee_waits: 0,
    shadow_window_extensions: 0,
  };

  function _leaderOf(w) {
    const r = proposeRoundOf(w);
    const committee = committeeAt(r) || [];
    if (committee.length === 0) return { leader: null, committee };
    return { leader: committee[w % committee.length], committee };
  }

  function _anchorOf(w) {
    const { leader, committee } = _leaderOf(w);
    if (!leader) return { leader: null, anchor: null, committee };
    return { leader, anchor: getCertificateByAuthorRound(leader, proposeRoundOf(w)) || null, committee };
  }

  /**
   * "valid", "invalid" or "wait": with requireParentQuorum an anchor needs at
   * least Q distinct committee parents from exactly round r - 1; a parent not
   * stored yet means wait. Without it every anchor is valid.
   */
  function _anchorStatus(anchor) {
    if (!requireParentQuorum || anchor.round <= 1) return "valid";
    const prevCommittee = new Set(committeeAt(anchor.round - 1) || []);
    const backers = new Set();
    for (const h of anchor.parent_hashes || []) {
      const p = getCertificate(h);
      if (!p) { _missing(h, anchor); return "wait"; }
      if (p.round === anchor.round - 1 && prevCommittee.has(p.author_node_id)) backers.add(p.author_node_id);
    }
    return backers.size >= thresholds(prevCommittee.size).Q ? "valid" : "invalid";
  }

  /** Distinct committee authors at the vote round naming `anchor` as a parent. */
  function _votes(anchor, w, committee) {
    const members = new Set(committee);
    const voters = new Set();
    for (const c of getCertificatesByRound(proposeRoundOf(w) + 1) || []) {
      if (members.has(c.author_node_id) && (c.parent_hashes || []).includes(anchor.hash)) voters.add(c.author_node_id);
    }
    return voters.size;
  }

  /**
   * Is there a parent path from `from` down to `target`? Returns true, false,
   * or null when a certificate on the way is missing (view incomplete).
   */
  function _hasPath(from, target) {
    if (from.hash === target.hash) return true;
    const seen = new Set();
    const stack = [from];
    let missing = false;
    while (stack.length > 0) {
      const c = stack.pop();
      if (seen.has(c.hash)) continue;
      seen.add(c.hash);
      if (seen.size > SHADOW_WALK_MAX_CERTS) return null;
      // Parents sit below c.round: none can lead to target once c.round - 1 < target.round.
      if (c.round - 1 < target.round) continue;
      for (const h of c.parent_hashes || []) {
        if (h === target.hash) return true;
        if (seen.has(h)) continue;
        const p = getCertificate(h);
        if (!p) { missing = true; _missing(h, c); continue; }
        if (p.round > target.round) stack.push(p);
      }
    }
    return missing ? null : false;
  }

  /**
   * A leader with no stored certificate at round `r` is skipped only when the
   * full history of `head` down to `r` is present and holds no certificate by
   * that leader at `r`. Returns the found certificate, false (truly absent) or
   * null (history incomplete, wait).
   */
  function _findInHistory(head, leader, r) {
    const seen = new Set();
    const stack = [head];
    let missing = false;
    while (stack.length > 0) {
      const c = stack.pop();
      if (seen.has(c.hash)) continue;
      seen.add(c.hash);
      if (seen.size > SHADOW_WALK_MAX_CERTS) return null;
      if (c.round === r && c.author_node_id === leader) return c;
      if (c.round - 1 < r) continue;
      for (const h of c.parent_hashes || []) {
        if (seen.has(h)) continue;
        const p = getCertificate(h);
        if (!p) { missing = true; _missing(h, c); continue; }
        if (p.round >= r) stack.push(p);
      }
    }
    return missing ? null : false;
  }

  /**
   * True when no wave after the last committed one whose vote round is below
   * `round` can ever be committed directly with an anchor `holds(hash)`
   * accepts, whatever certificates arrive later: that anchor is invalid, or
   * stays under V votes even if every member with no stored certificate at
   * the vote round voted for it (one certificate per author and round makes
   * the stored ones final). The caller passes a complete stored history: a
   * direct anchor is in every later certificate's history, so one outside it
   * (or not stored here) never commits directly.
   */
  function noDirectCommitBefore(round, holds) {
    for (let w = Math.max(_lastCommittedWave + 1, _floorWave ?? 0); proposeRoundOf(w) + 1 < round; w++) {
      const { anchor, committee } = _anchorOf(w);
      if (!anchor || !holds(anchor.hash) || _anchorStatus(anchor) === "invalid") continue;
      const voteRound = proposeRoundOf(w) + 1;
      const atVote = typeof votesAtVoteRound === "function" ? votesAtVoteRound(w) === true : votesAtVoteRound;
      const voters = atVote ? (committeeAt(voteRound) || []) : committee;
      const { V } = thresholds(voters.length);
      if (V === 0) continue;
      const byAuthor = new Map();
      for (const c of getCertificatesByRound(voteRound) || []) byAuthor.set(c.author_node_id, c);
      let possible = 0;
      for (const m of voters) {
        const c = byAuthor.get(m);
        if (!c || (c.parent_hashes || []).includes(anchor.hash)) possible++;
      }
      if (possible >= V) return false;
    }
    return true;
  }

  /**
   * Evaluate every wave whose vote round is at most `uptoVoteRound`.
   * Returns the anchors newly committed, oldest first.
   */
  function advance(uptoVoteRound) {
    const out = [];
    try {
      const lastWave = waveOfRound(Number(uptoVoteRound) - 1);
      if (!Number.isFinite(lastWave) || lastWave < 0) return out;
      if (_floorWave === null) _floorWave = lastWave;   // start from the present
      // After a long stall the oldest certificates may be pruned; never walk
      // further back than the bound (counted, so it is visible).
      if (lastWave - Math.max(_lastCommittedWave + 1, _floorWave) > _maxWalk) {
        _floorWave = lastWave - _maxWalk;
        _metrics.shadow_floor_resets++;
      }
      const startWave = Math.max(_lastCommittedWave + 1, _floorWave);
      // Never decide past a wave whose committee the node cannot know yet.
      let topWave = lastWave;
      if (typeof canDecide === "function") {
        while (topWave >= startWave && !canDecide(topWave)) topWave--;
        if (topWave < lastWave) _metrics.shadow_committee_waits++;
      }
      // Newest directly committable anchor at or below topWave. Returns
      // "commit", "wait" or "none".
      const scan = (from, gate) => {
        for (let w = from; w >= startWave; w--) {
          if (gate && w <= topWave) return "none";
          const { leader, anchor, committee } = _anchorOf(w);
          if (!anchor) continue;
          const atVote = typeof votesAtVoteRound === "function" ? votesAtVoteRound(w) === true : votesAtVoteRound;
          const voters = atVote ? (committeeAt(proposeRoundOf(w) + 1) || []) : committee;
          const { V } = thresholds(voters.length);
          if (V === 0 || _votes(anchor, w, voters) < V) continue;
          const st = _anchorStatus(anchor);
          if (st === "wait") { _metrics.shadow_undecided_waits++; return "wait"; }
          if (st === "invalid") continue;
          // Walk back from w to startWave.
          const chain = [{ w, leader, anchor, direct: true }];
          let head = anchor;
          const skipped = [];
          let undecided = false;
          for (let k = w - 1; k >= startWave; k--) {
            const prev = _anchorOf(k);
            if (!prev.anchor && prev.leader) {
              const found = _findInHistory(head, prev.leader, proposeRoundOf(k));
              if (found === null) { undecided = true; break; }
              if (found) prev.anchor = found;
            }
            if (!prev.anchor) { skipped.push({ w: k, leader: prev.leader }); continue; }
            const pst = _anchorStatus(prev.anchor);
            if (pst === "wait") { undecided = true; break; }
            if (pst === "invalid") { skipped.push({ w: k, leader: prev.leader }); continue; }
            const p = _hasPath(head, prev.anchor);
            if (p === null) { undecided = true; break; }
            if (p) { chain.push({ w: k, leader: prev.leader, anchor: prev.anchor, direct: false }); head = prev.anchor; }
            else skipped.push({ w: k, leader: prev.leader });
          }
          if (undecided) { _metrics.shadow_undecided_waits++; return "wait"; }
          // Past the window only when the chain commits no committee change.
          let voidRotations = null;
          if (gate) {
            // An older direct anchor whose chain passes is what a node deciding earlier committed.
            const g = gate(anchor.hash, w);
            if (!g) { _metrics.shadow_undecided_waits++; continue; }
            if (g !== true && Array.isArray(g.voidRotations) && g.voidRotations.length > 0) voidRotations = g.voidRotations;
            _metrics.shadow_window_extensions++;
          }
          for (const sk of skipped) _record(sk.w, { anchor: null, leader: sk.leader, direct: false });
          for (const c of chain.reverse()) {
            _record(c.w, { anchor: c.anchor.hash, leader: c.leader, direct: c.direct });
            if (c.direct) _metrics.shadow_direct_commits++; else _metrics.shadow_linked_commits++;
            const row = { wave: c.w, round: proposeRoundOf(c.w), anchor: c.anchor.hash, leader: c.leader, direct: c.direct };
            if (voidRotations) row.voidRotations = voidRotations;
            out.push(row);
          }
          _metrics.shadow_skipped_waves += skipped.length;
          _lastCommittedWave = w;
          return "commit";
        }
        return "none";
      };
      const r = scan(topWave, null);
      // Nothing inside the window can commit: try past it, rotation-free only.
      if (r === "none" && topWave < lastWave && typeof extendWindow === "function") scan(lastWave, extendWindow);
    } catch (err) {
      _metrics.shadow_errors++;
      if (onError) { try { onError(err, uptoVoteRound); } catch { /* ignore */ } }
    }
    return out;
  }

  function _record(w, d) {
    _decisions.set(w, d);
    while (_decisions.size > decisionsKept) _decisions.delete(_decisions.keys().next().value);
  }

  /** Decision for a wave: { anchor, leader, direct } or undefined if not decided. */
  function decisionAt(w) { return _decisions.get(w); }

  /**
   * Fingerprint of decided waves in [fromWave, toWave] (only waves this node
   * decided). Nodes compare it over a range they have all decided.
   */
  function digest(fromWave, toWave) {
    let d = shake256("tip-shadow-decisions-v1");
    let count = 0;
    let lo = null, hi = null;
    const waves = [..._decisions.keys()].filter(w => w >= fromWave && w <= toWave).sort((a, b) => a - b);
    for (const w of waves) {
      const x = _decisions.get(w);
      d = shake256(`${d}|${w}|${x.anchor || "-"}`);
      count++;
      if (lo === null) lo = w;
      hi = w;
    }
    return { from_wave: fromWave, to_wave: toWave, count, first_wave: lo, last_wave: hi, digest: d };
  }

  function stats() {
    return {
      ..._metrics,
      shadow_last_committed_wave: _lastCommittedWave,
      shadow_floor_wave: _floorWave,
      shadow_decisions_kept: _decisions.size,
    };
  }

  return { advance, decisionAt, digest, stats, noDirectCommitBefore };
}

module.exports = { createShadowDecider, thresholds, waveOfRound, proposeRoundOf, SHADOW_DECISIONS_KEPT };
