/**
 * @file @tip-protocol/node/src/schemas/prescan-review-closed.js
 * @description Canonical schema for `PRESCAN_REVIEW_CLOSED`: no reviewer
 * decided, so the network closes the review with no penalty and no dispute.
 * Node-signed (envelope), emitted by the prescan-review trigger from
 * PRESCAN_REVIEW_CAP.CLOSE_ACTIVATION_MS for three cases on one post:
 *
 *   cap       registered post waiting for a reviewer, no-show cap reached
 *   window    cap auto-confirm still in the creator's decision window
 *   dispute   cap auto-confirm escalated to an auto dispute no jury ever sat
 *
 * In every case the post goes back to `registered` and keeps its label. The
 * review_id derives from the ctid alone, so the copies several nodes propose
 * for one post collide and only one commits.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { schemaError } = require("./_common");
const { shake256 } = require("../../../shared/crypto");
const {
  TX_TYPES, ORIGIN, CONTENT_STATUS, PRESCAN_REVIEW_STATES, PRESCAN_REVIEW_CAP,
  SIGNATURE_SCOPE, SIGNED_BY_KIND,
} = require("../../../shared/constants");
const { countNoShows } = require("./prescan-review-confirmed");

const TX_TYPE = TX_TYPES.PRESCAN_REVIEW_CLOSED;
const SIGNATURE_SCOPE_VALUE = SIGNATURE_SCOPE.ENVELOPE;
const SIGNED_BY = SIGNED_BY_KIND.NODE;

function closeReviewId(ctid) {
  return `pr_${shake256(`prescan_review_close:${ctid}`).slice(0, 32)}`;
}

/** A review row the no-show cap made (no reviewer), in any state. */
function isCapReview(review) {
  return !!review && !review.assigned_reviewer
    && review.decision_note === PRESCAN_REVIEW_CAP.AUTO_DECISION_NOTE;
}

/** A slot the no-show cap auto-confirmed, still open or escalated. */
function isCapSlot(review) {
  return isCapReview(review)
    && (review.state === PRESCAN_REVIEW_STATES.CONFIRMED
      || review.state === PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE);
}

function _byTime(a, b) {
  return (a.timestamp - b.timestamp) || (a.tx_id < b.tx_id ? -1 : a.tx_id > b.tx_id ? 1 : 0);
}

function _capCase(content, reviews, dag) {
  if (content.origin_code !== ORIGIN.OH
    || (content.prescan_tier !== "high" && content.prescan_tier !== "critical")) {
    throw schemaError(409, `Content is not awaiting review: ${content.ctid}`, "content_not_reviewable");
  }
  if (reviews.some(r => r.state !== PRESCAN_REVIEW_STATES.RECUSED && r.state !== PRESCAN_REVIEW_STATES.CLAIMED_OVER)) {
    throw schemaError(409, `Content already has a review: ${content.ctid}`, "review_exists");
  }
  const noShows = countNoShows(dag, content.ctid);
  if (noShows < PRESCAN_REVIEW_CAP.MAX_NO_SHOWS) {
    throw schemaError(409, `No-show cap not reached for ${content.ctid} (${noShows}/${PRESCAN_REVIEW_CAP.MAX_NO_SHOWS})`, "no_show_cap_not_reached");
  }
  return "cap";
}

function _windowCase(content, dag) {
  const open = dag.getOpenPrescanReviewByCtid(content.ctid);
  if (!isCapSlot(open) || open.state !== PRESCAN_REVIEW_STATES.CONFIRMED) {
    throw schemaError(409, `The open review is not a no-show cap auto-confirm: ${content.ctid}`, "review_not_cap");
  }
  return "window";
}

function _notCapDispute(ctid) {
  return schemaError(409, `The dispute on ${ctid} is not a no-show cap auto dispute`, "dispute_not_cap");
}

function _disputeCase(content, reviews, dag) {
  const slotIds = new Set(reviews.filter(isCapSlot).map(r => r.review_id));
  if (slotIds.size === 0) throw _notCapDispute(content.ctid);
  const disputes = [...(dag.getTxsByTypeAndCtid(TX_TYPES.CONTENT_DISPUTED, content.ctid) || [])].sort(_byTime);
  // A cap slot has no reviewer, so any auto dispute it is the source of is
  // jury-less unless a jury was seated since: the window expiring, or the
  // creator escalating it by hand before this rule existed.
  const capDisputes = disputes.filter(t => t.data?.auto && slotIds.has(t.data.source_review_id));
  const latest = disputes[disputes.length - 1];
  if (!latest || !capDisputes.includes(latest)) throw _notCapDispute(content.ctid);
  // Duplicate auto disputes for one cap case land seconds apart; the case
  // starts at the first. A jury seated or a verdict since then means it is moving.
  const since = capDisputes[0].timestamp;
  const moved = [TX_TYPES.JURY_SUMMONS, TX_TYPES.ADJUDICATION_RESULT, TX_TYPES.APPEAL_FILED]
    .some(type => (dag.getTxsByTypeAndCtid(type, content.ctid) || []).some(t => t.timestamp >= since));
  if (moved) {
    throw schemaError(409, `The dispute on ${content.ctid} already has a jury or a verdict`, "dispute_has_jury");
  }
  return "dispute";
}

/** Which close applies to this post now, or a schemaError saying why none does. */
function resolveClose(dag, ctid) {
  const content = dag.getContent(ctid);
  if (!content) {
    throw schemaError(404, `Content not found: ${ctid}`, "content_not_found");
  }
  const reviews = dag.getPrescanReviewsByCtid(ctid) || [];
  switch (content.status) {
    case CONTENT_STATUS.REGISTERED: return _capCase(content, reviews, dag);
    case CONTENT_STATUS.PENDING_REVIEW: return _windowCase(content, dag);
    case CONTENT_STATUS.DISPUTED: return _disputeCase(content, reviews, dag);
    default:
      throw schemaError(409, `Content cannot be closed as no reviewer decided (status=${content.status})`, "content_not_closable");
  }
}

function _validateShape(d) {
  if (typeof d.review_id !== "string" || d.review_id.length === 0) {
    throw schemaError(400, "review_id is required", "review_id_required");
  }
  if (typeof d.ctid !== "string" || !d.ctid.startsWith("tip://c/")) {
    throw schemaError(400, "ctid is required (tip://c/...)", "ctid_required");
  }
  if (typeof d.creator_tip_id !== "string" || !d.creator_tip_id.startsWith("tip://id/")) {
    throw schemaError(400, "creator_tip_id is required (tip://id/...)", "creator_tip_id_required");
  }
  if (typeof d.node_id !== "string" || !d.node_id.startsWith("tip://node/")) {
    throw schemaError(400, "node_id is required (tip://node/...)", "node_id_required");
  }
}

/**
 * State-level verification at consensus replay. The node envelope signature
 * is verified by the unified dispatcher; the activation gate by the
 * commit-handler, which holds the round's cert timestamp.
 */
function verifyTx(tx, dag) {
  const d = tx.data || {};
  try {
    _validateShape(d);
    const node = dag.getNode(d.node_id);
    if (!node) {
      throw schemaError(412, `Node not registered: ${d.node_id}`, "node_not_registered");
    }
    if (node.status !== "active") {
      throw schemaError(403, `Node not active: ${d.node_id}`, "node_inactive");
    }
    if (d.review_id !== closeReviewId(d.ctid)) {
      throw schemaError(400, `review_id must derive from the ctid: ${d.ctid}`, "review_id_invalid");
    }
    if (dag.getPrescanReview(d.review_id)) {
      throw schemaError(409, `Review already closed: ${d.ctid}`, "review_exists");
    }
    const content = dag.getContent(d.ctid);
    if (content && content.author_tip_id !== d.creator_tip_id) {
      throw schemaError(400, `creator_tip_id is not the author of ${d.ctid}`, "creator_mismatch");
    }
    resolveClose(dag, d.ctid);
  } catch (err) {
    if (err && err.status) return { ok: false, status: err.status, error: err.error, code: err.code };
    throw err;
  }
  return { ok: true };
}

module.exports = {
  TX_TYPE,
  closeReviewId,
  isCapReview,
  isCapSlot,
  resolveClose,
  verifyTx,
  SIGNATURE_SCOPE: SIGNATURE_SCOPE_VALUE,
  SIGNED_BY,
};
