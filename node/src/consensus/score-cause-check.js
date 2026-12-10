/**
 * @file @tip-protocol/node/src/consensus/score-cause-check.js
 * @description Score changes are checked against the record that caused them.
 * Pure over committed state plus the current batch, so every node reaches the
 * same answer.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { TX_TYPES, VERDICT, VOTE, REGISTER_CREDIT } = require("../../../shared/constants");
const { DISPUTE, APPEAL, JURY, REVIEWER, REPUTATION, SCORE_EVENTS, VERIFY_CAPS } = require("../../../shared/protocol-constants");
const { fromIso, toIso } = require("../../../shared/time");

const MS_PER_DAY = 86_400_000;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

const T = TX_TYPES;
const ADJ = [T.ADJUDICATION_RESULT];
const APR = [T.APPEAL_RESULT];

// ── Party lookups ────────────────────────────────────────────────────────────

function _author(env, ctid, cause) {
  return cause?.data?.author_tip_id || env.dag.getContent(ctid)?.author_tip_id || null;
}

function _first(env, type, ctid) {
  const rows = env.dag.getTxsByTypeAndCtid(type, ctid) || [];
  return rows[0] || null;
}

function _disputer(env, ctid, cause) {
  return cause?.data?.disputer_tip_id || _first(env, T.CONTENT_DISPUTED, ctid)?.data?.disputer_tip_id || null;
}

function _appellant(env, ctid) {
  return _first(env, T.APPEAL_FILED, ctid)?.data?.appellant_tip_id || null;
}

function _rows(env, type, ctid) {
  const key = `${type}|${ctid}`;
  if (!env.memo[key]) env.memo[key] = env.dag.getTxsByTypeAndCtid(type, ctid) || [];
  return env.memo[key];
}

function _byJuror(env, type, ctid, tipId, isAppeal) {
  return _rows(env, type, ctid).some(s => s?.data?.juror_tip_id === tipId && !!s.data.is_appeal === isAppeal);
}

const _summoned = (env, ctid, tipId, isAppeal) => _byJuror(env, T.JURY_SUMMONS, ctid, tipId, isAppeal);
const _committedVote = (env, ctid, tipId, isAppeal) => _byJuror(env, T.JURY_VOTE_COMMIT, ctid, tipId, isAppeal);
const _revealed = (env, ctid, tipId, isAppeal) => _byJuror(env, T.JURY_VOTE_REVEAL, ctid, tipId, isAppeal);

// A no-show: summoned, no vote on the verdict (or, where the verdict lists
// none, no reveal on chain), and the commit matches the kind of no-show.
function _noShow(env, d, cause, field, isAppeal, hadCommit) {
  if (!_summoned(env, d.ctid, d.tip_id, isAppeal)) return false;
  const listed = Array.isArray(cause?.data?.[field]);
  if (listed ? !_absent(cause, field, d.tip_id) : _revealed(env, d.ctid, d.tip_id, isAppeal)) return false;
  return _committedVote(env, d.ctid, d.tip_id, isAppeal) === hadCommit;
}

const _decisive = (x) => x.data.verdict === VERDICT.UPHELD || x.data.verdict === VERDICT.DISMISSED
  || x.data.verdict === VERDICT.CONSERVATIVE_LABEL;
const _paysReviewer = (x) => x.data.verdict === VERDICT.UPHELD || x.data.verdict === VERDICT.CONSERVATIVE_LABEL;
const _afterNoQuorum = (x) => x.data.stage2_verdict === VERDICT.NO_QUORUM;
const _isEmail = (x) => {
  const e = x?.data?.extras && typeof x.data.extras === "object" ? x.data.extras.email : undefined;
  return !!e && typeof e === "object" && !Array.isArray(e);
};

function _review(env, reviewId) {
  return typeof env.dag.getPrescanReview === "function" ? env.dag.getPrescanReview(reviewId) : null;
}

function _reviewerOf(env, reviewId, ctid, tipId) {
  const r = _review(env, reviewId);
  return !!r && r.assigned_reviewer === tipId && (r.ctid || null) === (ctid || null);
}

function _anyReviewerOnCtid(env, ctid, tipId) {
  if (typeof env.dag.getPrescanReviewsByCtid !== "function") return false;
  return (env.dag.getPrescanReviewsByCtid(ctid) || []).some(r => r?.assigned_reviewer === tipId);
}

function _awardedCredit(env, tipId, ctid) {
  return (env.dag.getTxsByTypeAndCtid(T.SCORE_UPDATE, ctid) || [])
    .filter(t => t?.data?.tip_id === tipId
      && String(t.data.reason || "").startsWith(REGISTER_CREDIT.AWARD_REASON_PREFIX))
    .reduce((s, t) => s + (Number(t.data.delta) || 0), 0);
}

// Vote recorded on the verdict for this person, or undefined.
function _recordedVote(cause, field, tipId) {
  const votes = cause?.data?.[field];
  if (!Array.isArray(votes)) return undefined;
  const row = votes.find(v => v?.juror_tip_id === tipId);
  return row ? row.vote : undefined;
}

function _majority(votes) {
  const mm = votes.filter(v => v?.vote === VOTE.MISMATCH).length;
  const m = votes.filter(v => v?.vote === VOTE.MATCH).length;
  if (mm === m) return null;
  return mm > m ? VOTE.MISMATCH : VOTE.MATCH;
}

function _sideOk(cause, field, tipId, wantMajority) {
  const votes = cause?.data?.[field];
  if (!Array.isArray(votes)) return false;
  const vote = _recordedVote(cause, field, tipId);
  if (vote === undefined || vote === VOTE.ABSTAIN) return false;
  const maj = _majority(votes);
  if (!maj) return false;
  return (vote === maj) === wantMajority;
}

function _absent(cause, field, tipId) {
  return _recordedVote(cause, field, tipId) === undefined;
}

// ── Families ─────────────────────────────────────────────────────────────────
//
// Each family: reason (exact string for a ctid, or a prefix with an id),
// cause types, target(d, cause, env, id) and amount(d, cause, env, id).

const onCtid = (text) => (ctid) => `${text} on ${ctid}`;

const FAMILIES = [
  // Content lifecycle
  { name: "retraction", exact: (c) => `Content retracted (${c})`, causes: [T.CONTENT_RETRACTED],
    target: (d, x) => x.data.author_tip_id === d.tip_id,
    amount: (d) => d.delta === SCORE_EVENTS.CONTENT_RETRACTION.delta },
  { name: "verified", exact: (c) => `Content verified (${c})`, causes: [T.CONTENT_VERIFIED],
    target: (d, x, e) => x.data.author_tip_id === d.tip_id && e.dag.getContent(d.ctid)?.author_tip_id === d.tip_id,
    amount: (d, x) => d.delta > 0 && d.delta === x.data.weighted_delta
      && d.delta <= Math.max(VERIFY_CAPS.HIGH_TRUST_DELTA, VERIFY_CAPS.BASE_DELTA) },
  { name: "reg_credit", exact: (c) => `${REGISTER_CREDIT.AWARD_REASON_PREFIX}${c}`, causes: [T.REGISTER_CONTENT],
    target: (d, x) => x.data.signer_tip_id === d.tip_id && !_isEmail(x),
    amount: (d) => Number.isInteger(d.delta) && d.delta >= 1 && d.delta <= REGISTER_CREDIT.BASE },
  { name: "reg_credit_rev", exact: (c) => `${REGISTER_CREDIT.REVERSAL_REASON_PREFIX}${c}`, causes: [...ADJ, ...APR],
    target: (d, x, e) => x.data.verdict === VERDICT.UPHELD && _author(e, d.ctid, x) === d.tip_id,
    amount: (d, x, e) => d.delta < 0 && -d.delta <= _awardedCredit(e, d.tip_id, d.ctid) },
  { name: "reg_credit_restore", exact: (c) => `${REGISTER_CREDIT.RESTORE_REASON_PREFIX}${c}`, causes: APR,
    target: (d, x, e) => x.data.verdict !== VERDICT.UPHELD && _author(e, d.ctid, x) === d.tip_id,
    amount: (d, x, e) => d.delta > 0 && d.delta <= _awardedCredit(e, d.tip_id, d.ctid) },

  // Filing stakes
  { name: "dispute_stake", exact: onCtid("Dispute filing stake"), causes: [T.CONTENT_DISPUTED],
    target: (d, x) => x.data.disputer_tip_id === d.tip_id,
    amount: (d) => d.delta === -DISPUTE.DISPUTER_STAKE },
  { name: "appeal_stake", exact: onCtid("Appeal filing stake"), causes: [T.APPEAL_FILED],
    target: (d, x) => x.data.appellant_tip_id === d.tip_id,
    amount: (d) => d.delta === -APPEAL.APPELLANT_STAKE },

  // Stage 2 jurors
  { name: "jury_majority", exact: onCtid("Jury majority vote"), causes: ADJ,
    target: (d, x, e) => _decisive(x) && _summoned(e, d.ctid, d.tip_id, false) && _sideOk(x, "juror_votes", d.tip_id, true),
    amount: (d) => d.delta === JURY.JUROR_MAJORITY_BONUS },
  { name: "jury_minority", exact: onCtid("Jury minority vote"), causes: ADJ,
    target: (d, x, e) => _decisive(x) && _summoned(e, d.ctid, d.tip_id, false) && _sideOk(x, "juror_votes", d.tip_id, false),
    amount: (d) => d.delta === -JURY.JUROR_MINORITY_PENALTY },
  { name: "jury_no_reveal", exact: onCtid("Jury no-reveal"), causes: ADJ,
    target: (d, x, e) => _noShow(e, d, x, "juror_votes", false, true),
    amount: (d) => d.delta === -JURY.JUROR_NO_REVEAL_PENALTY },
  { name: "jury_no_commit", exact: onCtid("Jury no-commit"), causes: ADJ,
    target: (d, x, e) => _noShow(e, d, x, "juror_votes", false, false),
    amount: (d) => d.delta === -JURY.JUROR_NO_COMMIT_PENALTY },

  // Stage 3 experts
  { name: "expert_majority", exact: onCtid("Expert majority vote"), causes: APR,
    target: (d, x, e) => x.data.defaulted !== true && _summoned(e, d.ctid, d.tip_id, true) && _sideOk(x, "expert_votes", d.tip_id, true),
    amount: (d) => d.delta === JURY.EXPERT_MAJORITY_BONUS },
  { name: "expert_minority", exact: onCtid("Expert minority vote"), causes: APR,
    target: (d, x, e) => x.data.defaulted !== true && _summoned(e, d.ctid, d.tip_id, true) && _sideOk(x, "expert_votes", d.tip_id, false),
    amount: (d) => d.delta === -JURY.EXPERT_MINORITY_PENALTY },
  { name: "expert_no_reveal", exact: onCtid("Expert no-reveal"), causes: APR,
    target: (d, x, e) => _noShow(e, d, x, "expert_votes", true, true),
    amount: (d) => d.delta === -JURY.EXPERT_NO_REVEAL_PENALTY },
  { name: "expert_no_commit", exact: onCtid("Expert no-commit"), causes: APR,
    target: (d, x, e) => _noShow(e, d, x, "expert_votes", true, false),
    amount: (d) => d.delta === -JURY.EXPERT_NO_COMMIT_PENALTY },

  // Stage 2 parties
  { name: "dispute_upheld", exact: onCtid("Dispute upheld"), causes: ADJ,
    target: (d, x, e) => x.data.verdict === VERDICT.UPHELD && _disputer(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === DISPUTE.DISPUTER_STAKE + DISPUTE.UPHELD_BONUS },
  { name: "dispute_conservative", exact: onCtid("Dispute conservative-label"), causes: ADJ,
    target: (d, x, e) => x.data.verdict === VERDICT.CONSERVATIVE_LABEL && _disputer(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === DISPUTE.DISPUTER_STAKE },
  { name: "dispute_refund_no_quorum", exact: onCtid("Dispute refunded (terminal no-quorum)"), causes: [...ADJ, ...APR],
    target: (d, x, e) => (x.tx_type === T.ADJUDICATION_RESULT
      ? x.data.verdict === VERDICT.NO_QUORUM && x.data.terminal === true
      : x.data.defaulted === true && _afterNoQuorum(x)) && _disputer(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === DISPUTE.DISPUTER_STAKE },
  { name: "author_penalty", exact: onCtid("Author penalty: UPHELD"), causes: ADJ,
    target: (d, x, e) => x.data.verdict === VERDICT.UPHELD && _author(e, d.ctid, x) === d.tip_id,
    amount: (d, x) => d.delta < 0 && d.delta === x.data.author_score_delta },
  { name: "vindication", exact: onCtid("Dispute vindication"), causes: ADJ,
    target: (d, x, e) => x.data.verdict === VERDICT.DISMISSED && _author(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === DISPUTE.VINDICATION_BONUS },

  // Stage 3 parties
  { name: "appeal_refund_no_result", exact: onCtid("Appeal stake refunded (no result)"), causes: APR,
    target: (d, x, e) => x.data.defaulted === true && _appellant(e, d.ctid) === d.tip_id,
    amount: (d) => d.delta === APPEAL.APPELLANT_STAKE },
  { name: "appeal_overturned", exact: onCtid("Appeal overturned"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _appellant(e, d.ctid) === d.tip_id,
    amount: (d) => d.delta === APPEAL.APPELLANT_STAKE + APPEAL.OVERTURN_BONUS },
  { name: "ov_settlement_reversed", exact: onCtid("Appeal overturned: Stage 2 settlement reversed"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _disputer(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === -(DISPUTE.DISPUTER_STAKE + DISPUTE.UPHELD_BONUS) },
  { name: "ov_stake_refund_bonus", exact: onCtid("Appeal overturned: stake refunded + bonus"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _disputer(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === DISPUTE.DISPUTER_STAKE + DISPUTE.UPHELD_BONUS },
  { name: "ov_penalty_reversed", exact: onCtid("Appeal overturned: Stage 2 penalty reversed"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _author(e, d.ctid, x) === d.tip_id,
    amount: (d, x) => d.delta > 0 && d.delta === -x.data.original_author_delta },
  { name: "ov_vindication", exact: onCtid("Appeal overturned: vindication"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _author(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === DISPUTE.VINDICATION_BONUS },
  { name: "ov_mismatch_confirmed", exact: onCtid("Appeal overturned: mismatch confirmed"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _author(e, d.ctid, x) === d.tip_id,
    amount: (d, x) => d.delta < 0 && d.delta === x.data.overturn_author_delta },
  { name: "ov_vindication_retracted", exact: onCtid("Appeal overturned: vindication retracted"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _author(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === -DISPUTE.VINDICATION_BONUS },
  { name: "ov_review_bonus_reversed", exact: onCtid("Appeal overturned: Stage 2 review_correct_bonus reversed"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _anyReviewerOnCtid(e, d.ctid, d.tip_id),
    amount: (d) => d.delta === -REVIEWER.CORRECT_BONUS },
  { name: "ov_clawback_reversed", exact: onCtid("Appeal overturned: wrong_dismiss_clawback reversed"), causes: APR,
    target: (d, x, e) => x.data.overturned === true && _anyReviewerOnCtid(e, d.ctid, d.tip_id),
    amount: (d) => d.delta === -REVIEWER.WRONG_DISMISS_CLAWBACK },
  { name: "s3_upheld_refund_bonus", exact: onCtid("Stage 3 verdict UPHELD: stake refunded + bonus"), causes: APR,
    target: (d, x, e) => _afterNoQuorum(x) && x.data.verdict === VERDICT.UPHELD && _disputer(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === DISPUTE.DISPUTER_STAKE + DISPUTE.UPHELD_BONUS },
  { name: "s3_upheld_author_penalty", exact: onCtid("Stage 3 verdict UPHELD: author penalty"), causes: APR,
    target: (d, x, e) => _afterNoQuorum(x) && x.data.verdict === VERDICT.UPHELD && _author(e, d.ctid, x) === d.tip_id,
    amount: (d, x) => d.delta < 0 && d.delta === x.data.overturn_author_delta },
  { name: "s3_conservative_refund", exact: onCtid("Stage 3 verdict CONSERVATIVE_LABEL: stake refunded"), causes: APR,
    target: (d, x, e) => _afterNoQuorum(x) && x.data.verdict === VERDICT.CONSERVATIVE_LABEL && _disputer(e, d.ctid, x) === d.tip_id,
    amount: (d) => d.delta === DISPUTE.DISPUTER_STAKE },

  // Reviewers (id-bearing reasons)
  { name: "review_correct_bonus", prefix: "review_correct_bonus:", causes: ADJ,
    target: (d, x, e, id) => _paysReviewer(x) && _reviewerOf(e, id, d.ctid, d.tip_id),
    amount: (d) => d.delta === REVIEWER.CORRECT_BONUS },
  { name: "review_correct_bonus_on_appeal", prefix: "review_correct_bonus_on_appeal:", causes: APR,
    target: (d, x, e, id) => x.data.overturned === true && _paysReviewer(x) && _reviewerOf(e, id, d.ctid, d.tip_id),
    amount: (d) => d.delta === REVIEWER.CORRECT_BONUS },
  { name: "review_correct_bonus_no_quorum", prefix: "review_correct_bonus_no_quorum:", causes: APR,
    target: (d, x, e, id) => _afterNoQuorum(x) && _paysReviewer(x) && _reviewerOf(e, id, d.ctid, d.tip_id),
    amount: (d) => d.delta === REVIEWER.CORRECT_BONUS },
  { name: "review_wrong_dismiss", prefix: "review_wrong_dismiss_clawback:", causes: ADJ,
    target: (d, x, e, id) => x.data.verdict === VERDICT.UPHELD && _reviewerOf(e, id, d.ctid, d.tip_id),
    amount: (d) => d.delta === REVIEWER.WRONG_DISMISS_CLAWBACK },
  { name: "review_wrong_dismiss_no_quorum", prefix: "review_wrong_dismiss_clawback_no_quorum:", causes: APR,
    target: (d, x, e, id) => _afterNoQuorum(x) && x.data.verdict === VERDICT.UPHELD && _reviewerOf(e, id, d.ctid, d.tip_id),
    amount: (d) => d.delta === REVIEWER.WRONG_DISMISS_CLAWBACK },
  { name: "review_dismissed", prefix: "review_dismissed:", causes: [T.PRESCAN_REVIEW_DISMISSED], noCtidOnCause: true,
    target: (d, x, e, id) => x.data.review_id === id && x.data.reviewer_tip_id === d.tip_id
      && (_review(e, id)?.ctid || null) === (d.ctid || null),
    amount: (d) => d.delta === REVIEWER.CORRECT_BONUS },
  { name: "accept_correction", prefix: "accept_correction:", causes: [T.UPDATE_ORIGIN],
    target: (d, x, e, id) => x.data.author_tip_id === d.tip_id && _review(e, id)?.ctid === d.ctid,
    amount: (d) => d.delta === REVIEWER.ACCEPT_CORRECTION_SCORE_DELTA },
  { name: "review_accepted_private", prefix: "review_accepted_private:", causes: [T.UPDATE_ORIGIN],
    target: (d, x, e, id) => _reviewerOf(e, id, d.ctid, d.tip_id),
    amount: (d) => d.delta === REVIEWER.CORRECT_BONUS },
];

const CLEAN_PREFIX = "clean_record_bonus:";

// Longest prefix first.
const PREFIX_FAMILIES = FAMILIES.filter(f => f.prefix).sort((a, b) => b.prefix.length - a.prefix.length);
const EXACT_FAMILIES = FAMILIES.filter(f => f.exact);

function _matchFamily(d) {
  const reason = typeof d.reason === "string" ? d.reason : "";
  if (typeof d.ctid === "string" && d.ctid) {
    for (const f of EXACT_FAMILIES) {
      if (f.exact(d.ctid) === reason) return { family: f, id: null };
    }
  }
  for (const f of PREFIX_FAMILIES) {
    if (reason.startsWith(f.prefix)) {
      const id = reason.slice(f.prefix.length);
      if (id) return { family: f, id };
    }
  }
  return null;
}

/**
 * @param {Object} deps
 * @param {Object} deps.dag
 * @returns {{ check: Function }}
 */
function createScoreCauseCheck({ dag }) {

  // The trigger's eligibility rules for one identity, from that identity's own
  // records: an OH or AA registration it signed in the window, no UPHELD
  // verdict against it in the window, no bonus in the window.
  function _cleanEligible(tipId, cutoff) {
    let content = false;
    for (const t of dag.getTxsBySubject(tipId) || []) {
      const x = t && t.data;
      if (!x || !(t.timestamp >= cutoff)) continue;
      if (t.tx_type === T.REGISTER_CONTENT && x.signer_tip_id === tipId
        && (x.origin_code === "OH" || x.origin_code === "AA")) content = true;
      else if (t.tx_type === T.ADJUDICATION_RESULT && x.author_tip_id === tipId && x.verdict === VERDICT.UPHELD) return false;
      else if (t.tx_type === T.SCORE_UPDATE && x.tip_id === tipId
        && typeof x.reason === "string" && x.reason.startsWith(CLEAN_PREFIX)) return false;
    }
    return content;
  }

  function _cleanRecord(tx, d, ctx) {
    const date = d.reason.slice(CLEAN_PREFIX.length);
    if (!DATE_RE.test(date)) return { ok: false, code: "bad_reason" };
    if (d.ctid || d.related_tx_id) return { ok: false, code: "bad_cause" };
    if (d.delta !== REPUTATION.CLEAN_PERIOD_BONUS) return { ok: false, code: "bad_amount" };
    let dayStart;
    try { dayStart = fromIso(`${date}T00:00:00.000Z`); } catch { return { ok: false, code: "bad_reason" }; }
    if (toIso(dayStart).slice(0, 10) !== date) return { ok: false, code: "bad_reason" };
    const certDay = Math.floor(ctx.certTimestamp / MS_PER_DAY) * MS_PER_DAY;
    if (dayStart !== certDay && dayStart !== certDay - MS_PER_DAY) return { ok: false, code: "stale_date" };
    // Signed on the day it names, so it cannot be dated back past a prior bonus.
    if (!Number.isFinite(tx.timestamp) || Math.floor(tx.timestamp / MS_PER_DAY) * MS_PER_DAY !== dayStart) {
      return { ok: false, code: "stale_date" };
    }
    const id = dag.getIdentity(d.tip_id);
    if (!id || id.status !== "active" || dag.isRevoked(d.tip_id)) return { ok: false, code: "bad_target" };
    const periodMs = REPUTATION.CLEAN_PERIOD_DAYS * MS_PER_DAY;
    if (typeof id.registered_at !== "number" || id.registered_at > dayStart - periodMs) return { ok: false, code: "bad_target" };
    const granted = ctx.memo.cleanGranted || (ctx.memo.cleanGranted = new Set());
    if (granted.has(d.tip_id)) return { ok: false, code: "bad_target" };
    if (!_cleanEligible(d.tip_id, dayStart - periodMs)) return { ok: false, code: "bad_target" };
    granted.add(d.tip_id);
    return { ok: true };
  }

  /**
   * @param {Object} tx                 A SCORE_UPDATE.
   * @param {Object} ctx
   * @param {number} ctx.certTimestamp
   * @param {Function} ctx.findCause    (txId) => { tx, state: "committed"|"accepted"|"later" } | null
   * @param {Object} [ctx.memo]         Per-batch cache.
   * @returns {{ ok: boolean, code?: string, family?: string, pendingCauseId?: string }}
   */
  function check(tx, ctx) {
    const d = (tx && tx.data) || {};
    if (!ctx.memo) ctx.memo = {};
    if (typeof d.tip_id !== "string" || !d.tip_id) return { ok: false, code: "bad_target" };
    if (typeof d.delta !== "number" || !Number.isFinite(d.delta)) {
      return { ok: false, code: "bad_amount" };
    }
    if (typeof d.reason === "string" && d.reason.startsWith(CLEAN_PREFIX)) {
      return { ..._cleanRecord(tx, d, ctx), family: "clean_record" };
    }

    const env = { dag, memo: ctx.memo };
    const m = _matchFamily(d);
    if (!m) return { ok: false, code: "unknown_reason" };
    const f = m.family;
    const out = (r) => ({ ...r, family: f.name });

    const causeId = d.related_tx_id;
    if (typeof causeId !== "string" || !causeId) return out({ ok: false, code: "no_cause" });
    const found = ctx.findCause(causeId);
    if (!found || !found.tx) return out({ ok: false, code: "no_cause" });
    if (found.state === "refused") return out({ ok: false, code: "cause_refused" });
    const cause = found.tx;
    if (!f.causes.includes(cause.tx_type) || !cause.data) return out({ ok: false, code: "bad_cause" });
    if (!f.noCtidOnCause && (cause.data.ctid || null) !== (d.ctid || null)) {
      return out({ ok: false, code: "bad_cause" });
    }
    if (!f.target(d, cause, env, m.id)) return out({ ok: false, code: "bad_target" });
    if (!f.amount(d, cause, env, m.id)) return out({ ok: false, code: "bad_amount" });
    return out(found.state === "later" ? { ok: true, pendingCauseId: causeId } : { ok: true });
  }

  return { check };
}

module.exports = { createScoreCauseCheck, FAMILIES, _matchFamily };
