/**
 * @file tests/services/dispute-sort-numeric.test.js
 * @description Read paths that sort transactions by time must sort numbers.
 * Tx timestamps are epoch ms; `b.timestamp.localeCompare(a.timestamp)` threw
 * "localeCompare is not a function" as soon as a list held two rows, which
 * broke:
 *   - jury history for anyone summoned to a second case;
 *   - jury history, the dashboard and the dispute list for a case with two
 *     disputes (the dashboard and the appealable list walk every recent
 *     verdict, so one such case broke them for every user);
 *   - a reviewer's history when they disputed twice in one review window.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { nowMs } = require(path.join(SHARED, "time"));
const { initCrypto, generateMLDSAKeypair, computeTxId, shake256 } = require(path.join(SHARED, "crypto"));
const { TX_TYPES, CONTENT_STATUS, VERDICT, PRESCAN_REVIEW_STATES } = require(path.join(SHARED, "constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createDisputeService } = require(path.join(SRC, "services", "dispute-service"));
const { createReviewService } = require(path.join(SRC, "services", "review-service"));

beforeAll(async () => { await initCrypto(); });

const NODE_ID = "tip://node/test";
const VP_ID = "tip://vp/v1";
const AUTHOR = "tip://id/US-aaaaaaaaaaaaaaaa";
const DISPUTER_1 = "tip://id/US-1111111111111111";
const DISPUTER_2 = "tip://id/US-2222222222222222";
const JUROR = "tip://id/US-jjjjjjjjjjjjjjjj";
const H = 3600000;

function _setup() {
  const dag = initDAG({ dbPath: ":memory:" });
  const nodeKp = generateMLDSAKeypair();
  dag.saveNode({ node_id: NODE_ID, name: "test", public_key: nodeKp.publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveVP({ vp_id: VP_ID, name: "vp1", jurisdiction: "US", jurisdiction_tier: "green", public_key: "00", status: "active", registered_at: 1767225600000 });
  for (const tipId of [AUTHOR, DISPUTER_1, DISPUTER_2, JUROR]) {
    dag.saveIdentity({
      tip_id: tipId, region: "US", public_key: "00", root_public_key: "00", vp_id: VP_ID,
      verification_tier: "T1", founding: false, status: "active", registered_at: 1767225600000, tx_id: shake256(`id:${tipId}`),
    });
    dag.setScore(tipId, 750, 0, 1767225600000);
  }
  const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey };
  const scoring = initScoring(dag, config);
  const disputes = createDisputeService({ dag, scoring, config, submitTx: () => {}, submitBatch: () => {} });
  const reviews = createReviewService({ dag, scoring, config, submitTx: () => {}, submitBatch: () => {} });
  return { dag, disputes, reviews };
}

function _addTx(dag, body) {
  const tx = { ...body, prev: body.prev || dag.getRecentPrev() };
  tx.tx_id = computeTxId(tx);
  tx.signature = "00";
  dag.addTx(tx);
  return tx;
}

function _content(dag, ctid) {
  dag.saveContent({ ctid, origin_code: "OH", content_hash: shake256(`c:${ctid}`), author_tip_id: AUTHOR, status: CONTENT_STATUS.DISPUTED, registered_at: 1775001600000, tx_id: shake256(`reg:${ctid}`) });
}

function _dispute(dag, ctid, disputer, ts) {
  return _addTx(dag, {
    tx_type: TX_TYPES.CONTENT_DISPUTED, timestamp: ts,
    data: { ctid, disputer_tip_id: disputer, author_tip_id: AUTHOR, reason: "origin_mismatch", claimed_origin: "AG", declared_origin: "OH", evidence_hash: shake256(`ev:${ctid}:${disputer}`), pre_dispute_status: CONTENT_STATUS.REGISTERED, stake: 50 },
  });
}

function _summon(dag, ctid, ts, disputeTxId) {
  return _addTx(dag, {
    tx_type: TX_TYPES.JURY_SUMMONS, timestamp: ts,
    data: { ctid, dispute_tx_id: disputeTxId, juror_tip_id: JUROR, stake: 10, commit_deadline: ts + 72 * H, reveal_deadline: ts + 84 * H, is_appeal: false, node_id: NODE_ID },
  });
}

function _verdict(dag, ctid, ts) {
  return _addTx(dag, {
    tx_type: TX_TYPES.ADJUDICATION_RESULT, timestamp: ts,
    data: { ctid, verdict: VERDICT.UPHELD, declared_origin: "OH", confirmed_origin: "AG", author_tip_id: AUTHOR, node_id: NODE_ID },
  });
}

describe("time sorts on dispute read paths are numeric", () => {
  test("jury history lists two cases, newest first", () => {
    const fx = _setup();
    const now = nowMs();
    _content(fx.dag, "tip://c/old"); _content(fx.dag, "tip://c/new");
    const dOld = _dispute(fx.dag, "tip://c/old", DISPUTER_1, now - 10 * H);
    const dNew = _dispute(fx.dag, "tip://c/new", DISPUTER_1, now - 2 * H);
    _summon(fx.dag, "tip://c/old", now - 10 * H + 1, dOld.tx_id);
    _summon(fx.dag, "tip://c/new", now - 2 * H + 1, dNew.tx_id);

    const out = fx.disputes.getJuryHistoryForTipId(JUROR, {});
    const ctids = (out.items || out.rows || out.history || []).map(r => r.ctid);
    expect(ctids).toEqual(["tip://c/new", "tip://c/old"]);
  });

  test("a case with two disputes: jury history names the latest dispute", () => {
    const fx = _setup();
    const now = nowMs();
    const ctid = "tip://c/two";
    _content(fx.dag, ctid);
    const first = _dispute(fx.dag, ctid, DISPUTER_1, now - 6 * H);
    const latest = _dispute(fx.dag, ctid, DISPUTER_2, now - 3 * H);
    _summon(fx.dag, ctid, now - 6 * H + 1, first.tx_id);

    const out = fx.disputes.getJuryHistoryForTipId(JUROR, {});
    const rows = out.items || out.rows || out.history || [];
    expect(rows).toHaveLength(1);
    expect(latest.tx_id.startsWith(rows[0].dispute_id)).toBe(true);
  });

  test("a recent verdict on a case with two disputes leaves every user's dashboard and dispute list working", () => {
    const fx = _setup();
    const now = nowMs();
    const ctid = "tip://c/two";
    _content(fx.dag, ctid);
    const first = _dispute(fx.dag, ctid, DISPUTER_1, now - 6 * H);
    _dispute(fx.dag, ctid, DISPUTER_2, now - 3 * H);
    _summon(fx.dag, ctid, now - 6 * H + 1, first.tx_id);
    _verdict(fx.dag, ctid, now - 60000);

    for (const who of [AUTHOR, DISPUTER_1, DISPUTER_2, JUROR]) {
      expect(() => fx.disputes.getUserDashboard(who)).not.toThrow();
      expect(() => fx.disputes.listDisputesForTipId(who)).not.toThrow();
    }
    // The author lost (UPHELD), so the appeal offer is still there.
    expect(fx.disputes.listDisputesForTipId(AUTHOR).appealable).toHaveLength(1);
  });

  test("a reviewer who disputed twice in one review window keeps a working history, oldest dispute first", () => {
    const fx = _setup();
    const now = nowMs();
    const ctid = "tip://c/rv";
    _content(fx.dag, ctid);
    fx.dag.savePrescanReview({
      review_id: "rv_1", ctid, creator_tip_id: AUTHOR, assigned_reviewer: DISPUTER_1,
      triggered_at_round: 1, triggered_at_ms: now - 30 * H, decided_at_round: 2, confirmed_at_round: 2, confirmed_at_ms: now - 29 * H,
      suggested_origin: "AG", state: PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE,
    });
    const first = _dispute(fx.dag, ctid, DISPUTER_1, now - 5 * H);
    _dispute(fx.dag, ctid, DISPUTER_1, now - 4 * H);
    _verdict(fx.dag, ctid, now - 3 * H);
    _verdict(fx.dag, ctid, now - 2 * H);

    let out;
    expect(() => { out = fx.reviews.listReviewsByReviewer(DISPUTER_1); }).not.toThrow();
    expect(out.reviews[0].dispute.dispute_tx_id).toBe(first.tx_id);
  });
});
