/**
 * @file @tip-protocol/node/src/services/oversight-service.js
 * @description One read-only snapshot of every adjudication seat on the
 * network: content reviews (assigned, waiting, awaiting the creator, coming
 * up), Stage-2 juries and Stage-3 expert panels still open, each person's
 * workload, the opted-in pools, the review desk roster, and cases that need
 * a human to look at them.
 *
 * Reads committed DAG state only. It emits no transaction and changes no
 * rule, so it cannot affect consensus. Every number is derived with the same
 * helpers and constants the protocol itself uses, so the view and the
 * network agree on what happens next.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs, fromIso } = require("../../../shared/time");
const {
  TX_TYPES, TIP_ID_TYPES, PRESCAN_REVIEW_STATES, PRESCAN_REVIEW_CAP, PRESCAN_REVIEW_DESK, VOTE, DISPUTE_REASON,
} = require("../../../shared/constants");
const { JURY, APPEAL, REVIEWER, CONTENT_GRACE } = require("../../../shared/protocol-constants");
const { getGenesisOrg } = require("../genesis");
const roster = require("../schemas/_org-members");
const { countNoShows } = require("../schemas/prescan-review-confirmed");
const { getReviewerNoShowCount } = require("../reviewer-selection");

const HOUR = 3600000;
// A deadline the round leader acts on is allowed this much slack before the
// view calls it overdue: one leader rotation plus clock skew.
const OVERDUE_SLACK_MS = 10 * 60000;
// "Due soon" windows for the attention list.
const REVIEW_DUE_SOON_MS = 6 * HOUR;
const VOTE_DUE_SOON_MS = 12 * HOUR;
// The node is single-threaded and consensus shares the thread, so the view
// bounds its own cost: one snapshot per 30s however many tabs ask, and pool
// counts (one pass over every identity) at most every 10 minutes.
const SNAPSHOT_TTL_MS = 30 * 1000;
const POOL_TTL_MS = 10 * 60 * 1000;
// Listing every identity joins each one to its active key by a scan of the
// key table, so its cost grows with the square of the identity count. Above
// this many identities the view skips pool counts rather than stall the node.
const POOL_MAX_IDENTITIES = 5000;

// Deadlines are written as epoch ms; older rows may carry ISO strings.
function toMs(v) {
  if (v == null) return null;
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  const n = Number(v);
  if (Number.isFinite(n)) return n;
  try { return fromIso(String(v)); } catch { return null; }
}

function byTime(a, b) {
  return (toMs(a.timestamp) ?? 0) - (toMs(b.timestamp) ?? 0) || (a.tx_id < b.tx_id ? -1 : 1);
}

function groupByCtid(txs) {
  const out = new Map();
  for (const tx of txs) {
    const ctid = tx?.data?.ctid;
    if (!ctid) continue;
    if (!out.has(ctid)) out.set(ctid, []);
    out.get(ctid).push(tx);
  }
  for (const list of out.values()) list.sort(byTime);
  return out;
}

function isPersonal(identity) {
  return (identity.tip_id_type || TIP_ID_TYPES.PERSONAL) === TIP_ID_TYPES.PERSONAL;
}
function consented(v) { return v === true || v === 1; }

function createOversightService({ dag, scoring, config, reviewService }) {
  if (!dag) throw new Error("oversight-service requires dag");

  function _constants() {
    return {
      review_sla_ms: REVIEWER.AUTO_RECUSE_AGE_MS,
      review_grace_ms: CONTENT_GRACE.FLAGGED_MS,
      creator_window_ms: REVIEWER.CREATOR_DECISION_WINDOW_MS,
      review_max_no_shows: PRESCAN_REVIEW_CAP.MAX_NO_SHOWS,
      reviewer_min_score: REVIEWER.MIN_SCORE,
      reviewer_max_noshow_recusals: REVIEWER.MAX_NOSHOW_RECUSALS,
      reviewer_noshow_sample: REVIEWER.NOSHOW_SAMPLE_SIZE,
      jury_size: JURY.SIZE,
      jury_quorum: JURY.QUORUM,
      jury_majority: JURY.MAJORITY_VOTE,
      jury_min_score: JURY.MIN_SCORE,
      jury_min_score_fallback: JURY.MIN_SCORE_FALLBACK,
      jury_commit_ms: JURY.COMMIT_WINDOW_HOURS * HOUR,
      jury_reveal_ms: JURY.REVEAL_WINDOW_HOURS * HOUR,
      expert_panel_size: APPEAL.EXPERT_COUNT,
      expert_min_votes: APPEAL.MIN_VOTES,
      expert_min_score: APPEAL.MIN_EXPERT_SCORE,
      expert_min_score_fallback: APPEAL.MIN_EXPERT_SCORE_FALLBACK,
      appeal_commit_ms: APPEAL.COMMIT_WINDOW_HOURS * HOUR,
      appeal_reveal_ms: APPEAL.REVEAL_WINDOW_HOURS * HOUR,
      appeal_window_ms: APPEAL.FILING_WINDOW_HOURS * HOUR,
      overdue_slack_ms: OVERDUE_SLACK_MS,
    };
  }

  let _snap = null;      // { at, value }
  let _pools = null;     // { at, value }

  // Whether the next reviewer draw can find anyone: the cascade's widest pass
  // (selectReviewer in reviewer-selection.js) is its hard filters plus a score
  // of at least JURY.MIN_SCORE_FALLBACK, so one such person is enough. Stops
  // at the first. Kept in step with selectReviewer by a test.
  function _someoneDrawable(identities) {
    for (const id of identities) {
      if (!id || !id.tip_id || !isPersonal(id) || !consented(id.reviewer_consent)) continue;
      if (dag.isRevoked(id.tip_id)) continue;
      if (getReviewerNoShowCount(dag, id.tip_id) > REVIEWER.MAX_NOSHOW_RECUSALS) continue;
      if (scoring && scoring.getScore(id.tip_id).score >= JURY.MIN_SCORE_FALLBACK) return true;
    }
    return false;
  }

  // Opted-in pools, at most every 10 minutes and only on a network small
  // enough that listing every identity is cheap.
  function _poolCounts(now, fresh) {
    if (!fresh && _pools && now - _pools.at < POOL_TTL_MS) return _pools.value;
    const count = typeof dag.identityCount === "function" ? dag.identityCount() : null;
    const pools = {
      identity_count: count, counted: false, counted_at_ms: now,
      reviewers_opted_in: null, reviewer_can_be_drawn: null,
      jurors_opted_in: null, jurors_at_min_score: null, jurors_at_fallback: null,
      experts_opted_in: null, experts_at_min_score: null, experts_at_fallback: null,
    };
    if (count != null && count <= POOL_MAX_IDENTITIES) {
      const identities = dag.getAllIdentities();
      Object.assign(pools, {
        counted: true, reviewers_opted_in: 0,
        jurors_opted_in: 0, jurors_at_min_score: 0, jurors_at_fallback: 0,
        experts_opted_in: 0, experts_at_min_score: 0, experts_at_fallback: 0,
      });
      for (const id of identities) {
        if (!isPersonal(id) || dag.isRevoked(id.tip_id)) continue;
        if (consented(id.reviewer_consent)) pools.reviewers_opted_in++;
        const juror = consented(id.juror_consent);
        const expert = consented(id.expert_consent);
        if (!juror && !expert) continue;
        const score = scoring ? scoring.getScore(id.tip_id).score : 0;
        if (juror) {
          pools.jurors_opted_in++;
          if (score >= JURY.MIN_SCORE) pools.jurors_at_min_score++;
          if (score >= JURY.MIN_SCORE_FALLBACK) pools.jurors_at_fallback++;
        }
        if (expert) {
          pools.experts_opted_in++;
          if (score >= APPEAL.MIN_EXPERT_SCORE) pools.experts_at_min_score++;
          if (score >= APPEAL.MIN_EXPERT_SCORE_FALLBACK) pools.experts_at_fallback++;
        }
      }
      pools.reviewer_can_be_drawn = _someoneDrawable(identities);
    }
    _pools = { at: now, value: pools };
    return pools;
  }

  function snapshot(opts = {}) {
    // A caller passing `now` (tests, tools) always gets a fresh build.
    if (!Number.isFinite(opts.now) && _snap && nowMs() - _snap.at < SNAPSHOT_TTL_MS) return _snap.value;
    const value = _build(opts);
    if (!Number.isFinite(opts.now)) _snap = { at: value.generated_at_ms, value };
    return value;
  }

  function _build(opts) {
    const now = Number.isFinite(opts.now) ? opts.now : nowMs();
    const names = new Map();
    const nameOf = (tip) => {
      if (!tip) return null;
      if (!names.has(tip)) names.set(tip, dag.getIdentity(tip)?.creator_name || null);
      return names.get(tip);
    };

    // Per person roll-up, filled as seats are walked.
    const people = new Map();
    const person = (tip) => {
      if (!people.has(tip)) {
        people.set(tip, {
          tip_id: tip, name: nameOf(tip),
          reviews_open: 0, reviews_awaiting_creator: 0, jury_seats_open: 0, panel_seats_open: 0,
          actions_owed: 0, oldest_since_ms: null,
          review_no_shows_recent: null, missed_commits: 0, missed_reveals: 0, desk_member: false,
        });
      }
      return people.get(tip);
    };
    const touch = (p, sinceMs) => {
      if (Number.isFinite(sinceMs) && (p.oldest_since_ms == null || sinceMs < p.oldest_since_ms)) p.oldest_since_ms = sinceMs;
    };

    const attention = [];

    // ── Review desk ───────────────────────────────────────────────────────
    const deskOrg = getGenesisOrg();
    const deskMembers = deskOrg
      ? roster.activeMembers(dag, deskOrg).filter(m => roster.rolesOf(m).includes(PRESCAN_REVIEW_DESK.ROLE))
      : [];
    const deskIds = new Set(deskMembers.map(m => m.member_tip_id));

    // ── Content reviews ───────────────────────────────────────────────────
    const open = reviewService && typeof reviewService.listOpenReviews === "function"
      ? reviewService.listOpenReviews()
      : { desk_active: false, reviews: [], waiting_for_reviewer: [], upcoming: [] };

    const assigned = open.reviews.map(r => {
      const row = dag.getPrescanReview(r.review_id) || {};
      const triggered = toMs(r.triggered_at_ms);
      const due = triggered != null ? triggered + REVIEWER.AUTO_RECUSE_AGE_MS : null;
      const priorNoShows = countNoShows(dag, r.ctid);
      const history = (dag.getPrescanReviewsByCtid(r.ctid) || [])
        .filter(h => h.review_id !== r.review_id && h.assigned_reviewer)
        .map(h => ({ reviewer_tip_id: h.assigned_reviewer, name: nameOf(h.assigned_reviewer), state: h.state, note: h.decision_note || null }));
      const out = {
        review_id: r.review_id,
        ctid: r.ctid,
        prescan_tier: r.prescan_tier,
        creator_tip_id: row.creator_tip_id || null,
        assigned_reviewer: r.assigned_reviewer,
        reviewer_name: nameOf(r.assigned_reviewer),
        reviewer_is_desk: deskIds.has(r.assigned_reviewer),
        triggered_at_ms: triggered,
        age_ms: triggered != null ? Math.max(0, now - triggered) : null,
        auto_recuse_at_ms: due,
        remaining_ms: due != null ? due - now : null,
        overdue: due != null && now > due + OVERDUE_SLACK_MS,
        post_no_shows: priorNoShows,
        // On the next SLA expiry the post reaches the cap: the trigger then
        // auto-confirms it as AG instead of drawing another reviewer.
        next_no_show_auto_confirms: priorNoShows + 1 >= PRESCAN_REVIEW_CAP.MAX_NO_SHOWS,
        previous_reviewers: history,
      };
      if (r.assigned_reviewer) {
        const p = person(r.assigned_reviewer);
        p.reviews_open++; p.actions_owed++; touch(p, triggered);
      }
      if (out.overdue) {
        attention.push({ severity: "red", kind: "review_overdue", ctid: r.ctid, review_id: r.review_id, tip_id: r.assigned_reviewer, due_ms: due });
      } else if (out.remaining_ms != null && out.remaining_ms <= REVIEW_DUE_SOON_MS) {
        attention.push({ severity: "amber", kind: "review_due_soon", ctid: r.ctid, review_id: r.review_id, tip_id: r.assigned_reviewer, due_ms: due });
      }
      return out;
    });

    const waiting = (open.waiting_for_reviewer || []).map(w => ({
      ctid: w.ctid,
      prescan_tier: w.prescan_tier,
      waiting_since_ms: toMs(w.waiting_since_ms),
      age_ms: w.idle_ms ?? null,
      post_no_shows: countNoShows(dag, w.ctid),
    }));

    const upcoming = (open.upcoming || []).map(u => ({
      ctid: u.ctid, prescan_tier: u.prescan_tier, opens_at_ms: toMs(u.claimable_at_ms), opens_in_ms: u.opens_in_ms ?? null,
    }));

    // CONFIRMED rows: the creator has the decision window, then the network
    // escalates to a dispute. Every confirmed row has confirmed_at <= now, so
    // a cutoff one window ahead returns all of them.
    // A review can stay CONFIRMED after its dispute is filed (the commit
    // flips it only when the dispute finds it open). The escalation trigger
    // skips any post that already has a CONTENT_DISPUTED, so do the same:
    // that post's case is in the dispute now, not waiting on the creator.
    const alreadyDisputed = (ctid) => (dag.getTxsByTypeAndCtid(TX_TYPES.CONTENT_DISPUTED, ctid) || []).length > 0;
    const awaitingCreator = (dag.getReviewsNeedingAutoEscalation(now + REVIEWER.CREATOR_DECISION_WINDOW_MS) || [])
      .filter(r => !alreadyDisputed(r.ctid))
      .map(r => {
        const confirmed = toMs(r.confirmed_at_ms);
        const escalates = confirmed != null ? confirmed + REVIEWER.CREATOR_DECISION_WINDOW_MS : null;
        if (r.assigned_reviewer) {
          const p = person(r.assigned_reviewer); p.reviews_awaiting_creator++;
        }
        return {
          review_id: r.review_id,
          ctid: r.ctid,
          creator_tip_id: r.creator_tip_id,
          creator_name: nameOf(r.creator_tip_id),
          assigned_reviewer: r.assigned_reviewer || null,
          reviewer_name: nameOf(r.assigned_reviewer),
          auto_confirmed: !r.assigned_reviewer,
          suggested_origin: r.suggested_origin || null,
          confirmed_at_ms: confirmed,
          escalates_at_ms: escalates,
          remaining_ms: escalates != null ? escalates - now : null,
          overdue: escalates != null && now > escalates + OVERDUE_SLACK_MS,
        };
      });
    for (const r of awaitingCreator) {
      if (r.overdue) attention.push({ severity: "red", kind: "escalation_overdue", ctid: r.ctid, review_id: r.review_id, tip_id: r.creator_tip_id, due_ms: r.escalates_at_ms });
    }

    // ── Disputes, juries and expert panels ───────────────────────────────
    const disputes = groupByCtid(dag.getTxsByType(TX_TYPES.CONTENT_DISPUTED) || []);
    const summons = groupByCtid(dag.getTxsByType(TX_TYPES.JURY_SUMMONS) || []);
    const commits = groupByCtid(dag.getTxsByType(TX_TYPES.JURY_VOTE_COMMIT) || []);
    const reveals = groupByCtid(dag.getTxsByType(TX_TYPES.JURY_VOTE_REVEAL) || []);
    const adjudications = groupByCtid(dag.getTxsByType(TX_TYPES.ADJUDICATION_RESULT) || []);
    const appealsFiled = groupByCtid(dag.getTxsByType(TX_TYPES.APPEAL_FILED) || []);
    const appealResults = groupByCtid(dag.getTxsByType(TX_TYPES.APPEAL_RESULT) || []);
    const reviewCloses = groupByCtid(dag.getTxsByType(TX_TYPES.PRESCAN_REVIEW_CLOSED) || []);

    const stageOf = (list, isAppeal) => (list || []).filter(t => !!t.data?.is_appeal === isAppeal);

    function seatState(ctid, isAppeal) {
      const seen = new Set();
      const seats = [];
      // Legacy duplicate summons exist (dispute-service comments); one seat each.
      for (const s of stageOf(summons.get(ctid), isAppeal)) {
        const tip = s.data?.juror_tip_id;
        if (!tip || seen.has(tip)) continue;
        seen.add(tip);
        seats.push({ tip_id: tip, summoned_at_ms: toMs(s.timestamp), commit_deadline: toMs(s.data.commit_deadline), reveal_deadline: toMs(s.data.reveal_deadline) });
      }
      const committed = new Set(stageOf(commits.get(ctid), isAppeal).map(t => t.data?.juror_tip_id));
      const revealedTxs = stageOf(reveals.get(ctid), isAppeal);
      const revealed = new Set(revealedTxs.map(t => t.data?.juror_tip_id));
      const nonAbstain = revealedTxs.filter(t => t.data?.vote && t.data.vote !== VOTE.ABSTAIN).length;
      return { seats, committed, revealed, nonAbstain };
    }

    function buildCase(ctid, isAppeal, filedTx) {
      const { seats, committed, revealed, nonAbstain } = seatState(ctid, isAppeal);
      const commitDeadline = seats[0]?.commit_deadline ?? null;
      const revealDeadline = seats[0]?.reveal_deadline ?? null;
      const size = isAppeal ? APPEAL.EXPERT_COUNT : JURY.SIZE;
      const phase = !seats.length ? "unseated"
        : (commitDeadline != null && now <= commitDeadline) ? "commit"
          : (revealDeadline != null && now <= revealDeadline) ? "reveal"
            : "awaiting_verdict";

      const members = seats.map(s => {
        const status = revealed.has(s.tip_id) ? "revealed" : committed.has(s.tip_id) ? "committed" : "summoned";
        const owes = (phase === "commit" && status === "summoned") ? "commit"
          : (phase === "reveal" && status === "committed") ? "reveal" : null;
        const missed = (phase !== "commit" && status === "summoned") ? "commit"
          : (phase === "awaiting_verdict" && status === "committed") ? "reveal" : null;
        const p = person(s.tip_id);
        if (phase !== "awaiting_verdict") {
          if (isAppeal) p.panel_seats_open++; else p.jury_seats_open++;
        }
        if (owes) { p.actions_owed++; touch(p, s.summoned_at_ms); }
        return { tip_id: s.tip_id, name: nameOf(s.tip_id), status, owes, missed };
      });

      // Votes a verdict can still count: everyone who may yet reveal.
      const canStillVote = phase === "commit"
        ? members.filter(m => m.status !== "summoned" || m.owes === "commit").length
        : members.filter(m => m.status === "revealed" || m.status === "committed").length;
      const needed = isAppeal ? APPEAL.MIN_VOTES : JURY.QUORUM;
      const quorumReachable = phase === "awaiting_verdict"
        ? (isAppeal ? nonAbstain >= APPEAL.MIN_VOTES : (revealed.size >= JURY.QUORUM && nonAbstain >= JURY.MAJORITY_VOTE))
        : canStillVote >= needed;

      const deadline = phase === "commit" ? commitDeadline : phase === "reveal" ? revealDeadline : null;
      const dispute = (disputes.get(ctid) || [])[0];
      const autoEscalation = !!(dispute?.data?.auto && dispute?.data?.reason === DISPUTE_REASON.CREATOR_WINDOW_EXPIRED);
      const flags = [];
      if (!seats.length) flags.push(autoEscalation ? "auto_escalation_without_jury" : (isAppeal ? "no_panel_seated" : "no_jury_seated"));
      else if (seats.length < size) flags.push("seats_short");
      if (phase === "awaiting_verdict" && revealDeadline != null && now > revealDeadline + OVERDUE_SLACK_MS) flags.push("verdict_overdue");
      if (seats.length && !quorumReachable) flags.push(isAppeal ? "votes_unreachable" : "quorum_unreachable");

      const out = {
        ctid,
        stage: isAppeal ? "expert_panel" : "jury",
        dispute_tx_id: dispute?.tx_id || null,
        appeal_tx_id: isAppeal ? (filedTx?.tx_id || null) : null,
        auto_escalation: autoEscalation,
        system_appeal: isAppeal ? filedTx?.data?.appellant_tip_id === "SYSTEM_AUTO_ESCALATION" : false,
        author_tip_id: dispute?.data?.author_tip_id || dag.getContent(ctid)?.author_tip_id || null,
        disputer_tip_id: dispute?.data?.disputer_tip_id || null,
        appellant_tip_id: isAppeal ? (filedTx?.data?.appellant_tip_id || null) : null,
        filed_at_ms: toMs((isAppeal ? filedTx : dispute)?.timestamp),
        age_ms: null,
        phase,
        seats_target: size,
        seats_filled: seats.length,
        committed: committed.size,
        revealed: revealed.size,
        votes_needed: needed,
        can_still_vote: phase === "awaiting_verdict" ? revealed.size : canStillVote,
        quorum_reachable: quorumReachable,
        commit_deadline_ms: commitDeadline,
        reveal_deadline_ms: revealDeadline,
        next_deadline_ms: deadline,
        remaining_ms: deadline != null ? deadline - now : null,
        members,
        flags,
      };
      out.age_ms = out.filed_at_ms != null ? Math.max(0, now - out.filed_at_ms) : null;

      if (flags.includes("no_jury_seated") || flags.includes("no_panel_seated") || flags.includes("auto_escalation_without_jury")) {
        attention.push({ severity: "red", kind: flags.find(f => f.includes("seated") || f.includes("without")), ctid, dispute_tx_id: out.dispute_tx_id, due_ms: null });
      }
      if (flags.includes("verdict_overdue")) {
        attention.push({ severity: "red", kind: "verdict_overdue", ctid, dispute_tx_id: out.dispute_tx_id, stage: out.stage, due_ms: revealDeadline });
      }
      if (flags.includes("quorum_unreachable") || flags.includes("votes_unreachable")) {
        attention.push({ severity: "amber", kind: isAppeal ? "votes_unreachable" : "quorum_unreachable", ctid, dispute_tx_id: out.dispute_tx_id, stage: out.stage, due_ms: deadline });
      } else if (deadline != null && out.remaining_ms <= VOTE_DUE_SOON_MS && members.some(m => m.owes)) {
        attention.push({ severity: "amber", kind: phase === "commit" ? "commits_due_soon" : "reveals_due_soon", ctid, dispute_tx_id: out.dispute_tx_id, stage: out.stage, due_ms: deadline });
      }
      return out;
    }

    // Missed-deadline history per person across every stage that has
    // reached its verdict (all time).
    function tallyMisses(ctid, isAppeal) {
      const { seats, committed, revealed } = seatState(ctid, isAppeal);
      for (const s of seats) {
        const p = person(s.tip_id);
        if (!committed.has(s.tip_id)) p.missed_commits++;
        else if (!revealed.has(s.tip_id)) p.missed_reveals++;
      }
    }

    const juries = [];
    const panels = [];
    let resolved30d = 0;
    const since30d = now - 30 * 24 * HOUR;
    for (const [ctid, filings] of disputes) {
      const adj = (adjudications.get(ctid) || [])[0];
      const filed = (appealsFiled.get(ctid) || [])[0];
      const appealResult = (appealResults.get(ctid) || [])[0];
      const lastFiled = toMs(filings[filings.length - 1].timestamp) ?? 0;
      const close = (reviewCloses.get(ctid) || []).find(c => (toMs(c.timestamp) ?? 0) >= lastFiled);
      if (adj) tallyMisses(ctid, false);
      if (appealResult) tallyMisses(ctid, true);
      if (appealResult) { if (toMs(appealResult.timestamp) >= since30d) resolved30d++; continue; }
      if (filed) { panels.push(buildCase(ctid, true, filed)); continue; }
      if (adj) { if (toMs(adj.timestamp) >= since30d) resolved30d++; continue; }
      // No reviewer decided: the network closed the case with no jury.
      if (close) { if (toMs(close.timestamp) >= since30d) resolved30d++; continue; }
      juries.push(buildCase(ctid, false, null));
    }
    const byDeadline = (a, b) => (a.next_deadline_ms ?? Infinity) - (b.next_deadline_ms ?? Infinity) || (a.filed_at_ms ?? 0) - (b.filed_at_ms ?? 0);
    juries.sort(byDeadline);
    panels.sort(byDeadline);

    // ── Pools ─────────────────────────────────────────────────────────────
    const pools = _poolCounts(now, Number.isFinite(opts.now));
    if (waiting.length && pools.reviewer_can_be_drawn === false) {
      attention.push({ severity: "red", kind: "reviewer_pool_empty", count: waiting.length, due_ms: null });
    }

    // ── People ────────────────────────────────────────────────────────────
    for (const m of deskMembers) person(m.member_tip_id).desk_member = true;
    for (const p of people.values()) {
      if (p.reviews_open || p.reviews_awaiting_creator) p.review_no_shows_recent = getReviewerNoShowCount(dag, p.tip_id);
    }
    const peopleList = [...people.values()]
      .filter(p => p.reviews_open || p.reviews_awaiting_creator || p.jury_seats_open || p.panel_seats_open || p.desk_member || p.missed_commits || p.missed_reveals)
      .sort((a, b) => b.actions_owed - a.actions_owed || (a.oldest_since_ms ?? Infinity) - (b.oldest_since_ms ?? Infinity) || (a.tip_id < b.tip_id ? -1 : 1));

    const severityRank = { red: 0, amber: 1 };
    attention.sort((a, b) => severityRank[a.severity] - severityRank[b.severity] || (a.due_ms ?? Infinity) - (b.due_ms ?? Infinity));

    return {
      generated_at_ms: now,
      node: { node_id: config?.nodeRegisteredId || config?.nodeId || null, version: config?.nodeVersion || null },
      constants: _constants(),
      totals: {
        reviews_assigned: assigned.length,
        reviews_waiting: waiting.length,
        reviews_upcoming: upcoming.length,
        reviews_awaiting_creator: awaitingCreator.length,
        juries_open: juries.length,
        panels_open: panels.length,
        attention_red: attention.filter(a => a.severity === "red").length,
        attention_amber: attention.filter(a => a.severity === "amber").length,
        people_with_seats: peopleList.filter(p => p.reviews_open || p.jury_seats_open || p.panel_seats_open).length,
        resolved_last_30d: resolved30d,
      },
      desk: {
        active: !!open.desk_active,
        org_tip_id: deskOrg,
        org_name: nameOf(deskOrg),
        members: deskMembers.map(m => ({ tip_id: m.member_tip_id, name: nameOf(m.member_tip_id), since_ms: toMs(m.accepted_at) })),
      },
      pools,
      reviews: { assigned, waiting, upcoming, awaiting_creator: awaitingCreator },
      juries,
      panels,
      people: peopleList,
      attention,
    };
  }

  return { snapshot };
}

module.exports = { createOversightService, _internal: { toMs, OVERDUE_SLACK_MS, POOL_MAX_IDENTITIES } };
