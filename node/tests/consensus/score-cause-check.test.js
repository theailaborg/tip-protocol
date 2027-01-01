/**
 * @file tests/consensus/score-cause-check.test.js
 * @description Score changes are checked against the record that caused them:
 * the checker on its own, then the commit handler before and after the start
 * time.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");

const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, signTransaction, computeTxId, shake256 } = require(path.join(SHARED, "crypto"));
const { TX_TYPES, VERDICT, VOTE, CONTENT_STATUS, REGISTER_CREDIT, SCORE_CAUSE_CHECK_ACTIVATION_MS } = require(path.join(SHARED, "constants"));
const { JURY, APPEAL, DISPUTE, REVIEWER, REPUTATION, SCORE_EVENTS } = require(path.join(SHARED, "protocol-constants"));
const { fromIso, toIso } = require(path.join(SHARED, "time"));
const { seedAnchorTx } = require(path.join(__dirname, "..", "helpers", "seed-anchor-tx"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { createCleanRecordTrigger } = require(path.join(SRC, "consensus", "clean-record-trigger"));
const { createScoreCauseCheck, FAMILIES, _matchFamily } = require(path.join(SRC, "consensus", "score-cause-check"));

beforeAll(async () => { await initCrypto(); });

const DAY = 86_400_000;
const T0 = 1767225600000;               // 2026-01-01
const CERT = fromIso("2026-12-01T00:10:00Z");
const CTID = "tip://c/OH-scorecause0000-0001";
const AUTHOR = "tip://id/author";
const DISPUTER = "tip://id/disputer";
const JURORS = ["tip://id/juror0", "tip://id/juror1", "tip://id/juror2"];
const OUTSIDER = "tip://id/outsider";

function _fx({ enforceFrom = 1 } = {}) {
  const dag = initDAG({ dbPath: ":memory:" });
  const nodes = ["tip://node/n1", "tip://node/n2"].map(nodeId => {
    const kp = generateMLDSAKeypair();
    dag.saveNode({ node_id: nodeId, name: nodeId, public_key: kp.publicKey, status: "active", registered_at: T0 });
    return { nodeId, ...kp };
  });
  const config = {
    nodeId: nodes[0].nodeId, nodeRegisteredId: nodes[0].nodeId, nodePrivateKey: nodes[0].privateKey,
    scoreCauseCheckActivationMs: enforceFrom,
  };
  const scoring = initScoring(dag, config);
  const handler = createCommitHandler({ dag, scoring, config });

  for (const tipId of [AUTHOR, DISPUTER, OUTSIDER, ...JURORS]) {
    const kp = generateMLDSAKeypair();
    dag.saveIdentity({
      tip_id: tipId, region: "US", public_key: kp.publicKey, root_public_key: "00", vp_id: "tip://vp/v1",
      verification_tier: "T1", founding: false, status: "active",
      registered_at: T0, tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: tipId }),
    });
    dag.setScore(tipId, 600, 0, T0);
  }
  dag.saveContent({
    ctid: CTID, origin_code: "OH", content_hash: shake256("c1"), author_tip_id: AUTHOR,
    status: CONTENT_STATUS.DISPUTED, registered_at: T0, tx_id: shake256("content"),
  });
  const fx = { dag, scoring, handler, config, nodes };
  fx.dispute = _committed(fx, TX_TYPES.CONTENT_DISPUTED, {
    ctid: CTID, disputer_tip_id: DISPUTER, reason: "origin_mismatch", claimed_origin: "AG",
    declared_origin: "OH", author_tip_id: AUTHOR, pre_dispute_status: CONTENT_STATUS.REGISTERED,
    stake: DISPUTE.DISPUTER_STAKE,
  });
  for (const j of JURORS) {
    _committed(fx, TX_TYPES.JURY_SUMMONS, {
      ctid: CTID, dispute_tx_id: fx.dispute.tx_id, juror_tip_id: j,
      commit_deadline: T0 + DAY, reveal_deadline: T0 + 2 * DAY, node_id: nodes[0].nodeId,
    });
  }
  return fx;
}

let _seq = 0;
function _committed(fx, tx_type, data, timestamp = T0 + 1000) {
  const body = { tx_type, timestamp: timestamp + (_seq++), prev: [], data };
  body.tx_id = computeTxId(body);
  body.signature = "00";
  fx.dag.addTx(body);
  return body;
}

function _signed(fx, tx_type, data, { nodeIndex = 0, timestamp = CERT - 60_000 } = {}) {
  const node = fx.nodes[nodeIndex];
  const body = { tx_type, timestamp: timestamp + (_seq++), prev: [], data: { ...data, node_id: node.nodeId } };
  body.tx_id = computeTxId(body);
  return signTransaction(body, node.privateKey);
}

function _su(fx, { tipId, delta, reason, ctid = CTID, related = null, nodeIndex = 0, timestamp }) {
  return _signed(fx, TX_TYPES.SCORE_UPDATE, {
    tip_id: tipId, delta, reason, ctid, related_tx_id: related,
  }, { nodeIndex, timestamp });
}

function _adj(fx, data, opts) {
  return _signed(fx, TX_TYPES.ADJUDICATION_RESULT, {
    ctid: CTID, declared_origin: "OH", confirmed_origin: "AG", reason: "origin_mismatch",
    author_tip_id: AUTHOR, disputer_tip_id: DISPUTER, pre_dispute_status: CONTENT_STATUS.REGISTERED,
    match_count: 0, mismatch_count: 2, abstain_count: 0, author_score_delta: -20,
    juror_votes: [
      { juror_tip_id: JURORS[0], vote: VOTE.MISMATCH },
      { juror_tip_id: JURORS[1], vote: VOTE.MISMATCH },
      { juror_tip_id: JURORS[2], vote: VOTE.MATCH },
    ],
    verdict: VERDICT.UPHELD,
    ...data,
  }, opts);
}

function _check(fx, tx, batch = [], certTimestamp = CERT) {
  const byId = new Map(batch.map(t => [t.tx_id, t]));
  return createScoreCauseCheck({ dag: fx.dag }).check(tx, {
    certTimestamp, memo: {},
    findCause: (id) => {
      const c = fx.dag.getTx(id);
      if (c) return { tx: c, state: "committed" };
      return byId.has(id) ? { tx: byId.get(id), state: "accepted" } : null;
    },
  });
}

// ═══════════════════════════════════════════════════════════════════════════
describe("reason table", () => {
  test("every family name is unique", () => {
    const names = FAMILIES.map(f => f.name);
    expect(new Set(names).size).toBe(names.length);
  });

  test("every reason the node writes matches a family", () => {
    // The strings below are copied from the producers (jury.js,
    // content-service, dispute-service, review-service). A new producer
    // reason must be added here and to the table.
    const c = CTID;
    const reasons = [
      `Content retracted (${c})`, `Content verified (${c})`,
      `${REGISTER_CREDIT.AWARD_REASON_PREFIX}${c}`, `${REGISTER_CREDIT.REVERSAL_REASON_PREFIX}${c}`,
      `${REGISTER_CREDIT.RESTORE_REASON_PREFIX}${c}`,
      `Dispute filing stake on ${c}`, `Appeal filing stake on ${c}`,
      `Jury majority vote on ${c}`, `Jury minority vote on ${c}`, `Jury no-reveal on ${c}`, `Jury no-commit on ${c}`,
      `Expert majority vote on ${c}`, `Expert minority vote on ${c}`, `Expert no-reveal on ${c}`, `Expert no-commit on ${c}`,
      `Dispute upheld on ${c}`, `Dispute conservative-label on ${c}`, `Dispute refunded (terminal no-quorum) on ${c}`,
      `Author penalty: UPHELD on ${c}`, `Dispute vindication on ${c}`,
      `Appeal stake refunded (no result) on ${c}`, `Appeal overturned on ${c}`,
      `Appeal overturned: Stage 2 settlement reversed on ${c}`, `Appeal overturned: stake refunded + bonus on ${c}`,
      `Appeal overturned: Stage 2 penalty reversed on ${c}`, `Appeal overturned: vindication on ${c}`,
      `Appeal overturned: mismatch confirmed on ${c}`, `Appeal overturned: vindication retracted on ${c}`,
      `Appeal overturned: Stage 2 review_correct_bonus reversed on ${c}`,
      `Appeal overturned: wrong_dismiss_clawback reversed on ${c}`,
      `Stage 3 verdict UPHELD: stake refunded + bonus on ${c}`, `Stage 3 verdict UPHELD: author penalty on ${c}`,
      `Stage 3 verdict CONSERVATIVE_LABEL: stake refunded on ${c}`,
      "review_correct_bonus:r1", "review_correct_bonus_on_appeal:r1", "review_correct_bonus_no_quorum:r1",
      "review_wrong_dismiss_clawback:r1", "review_wrong_dismiss_clawback_no_quorum:r1",
      "review_dismissed:r1", "accept_correction:r1", "review_accepted_private:r1",
    ];
    const seen = new Set();
    for (const reason of reasons) {
      const m = _matchFamily({ reason, ctid: c });
      expect({ reason, matched: !!m }).toEqual({ reason, matched: true });
      seen.add(m.family.name);
    }
    expect(seen.size).toBe(FAMILIES.length);
  });

  test("a reason for another ctid does not match", () => {
    expect(_matchFamily({ reason: "Content retracted (tip://c/OTHER)", ctid: CTID })).toBeNull();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe("checker", () => {
  test("retraction: pass, then every forged variant", () => {
    const fx = _fx();
    const retract = _committed(fx, TX_TYPES.CONTENT_RETRACTED, { ctid: CTID, author_tip_id: AUTHOR, origin_code: "OH" });
    const d = SCORE_EVENTS.CONTENT_RETRACTION.delta;
    const base = { tipId: AUTHOR, delta: d, reason: `Content retracted (${CTID})`, related: retract.tx_id };
    expect(_check(fx, _su(fx, base)).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...base, reason: "manual adjustment" })).code).toBe("unknown_reason");
    expect(_check(fx, _su(fx, { ...base, related: null })).code).toBe("no_cause");
    expect(_check(fx, _su(fx, { ...base, related: shake256("nothing") })).code).toBe("no_cause");
    expect(_check(fx, _su(fx, { ...base, related: fx.dispute.tx_id })).code).toBe("bad_cause");
    expect(_check(fx, _su(fx, { ...base, tipId: OUTSIDER })).code).toBe("bad_target");
    expect(_check(fx, _su(fx, { ...base, delta: -50 })).code).toBe("bad_amount");
    expect(_check(fx, _su(fx, { ...base, delta: -1000 })).code).toBe("bad_amount");
  });

  test("a cause for one ctid cannot pay out on another", () => {
    const fx = _fx();
    const other = "tip://c/OH-scorecause0000-0002";
    const retract = _committed(fx, TX_TYPES.CONTENT_RETRACTED, { ctid: other, author_tip_id: AUTHOR, origin_code: "OH" });
    const r = _check(fx, _su(fx, {
      tipId: AUTHOR, delta: SCORE_EVENTS.CONTENT_RETRACTION.delta,
      reason: `Content retracted (${CTID})`, related: retract.tx_id,
    }));
    expect(r.code).toBe("bad_cause");
  });

  test("verification pays exactly the recorded amount", () => {
    const fx = _fx();
    const v = _committed(fx, TX_TYPES.CONTENT_VERIFIED, {
      ctid: CTID, verifier_tip_id: OUTSIDER, verdict: "ORIGIN_CONFIRMED", weighted_delta: 2, author_tip_id: AUTHOR,
    });
    const base = { tipId: AUTHOR, delta: 2, reason: `Content verified (${CTID})`, related: v.tx_id };
    expect(_check(fx, _su(fx, base)).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...base, delta: 300 })).code).toBe("bad_amount");
    expect(_check(fx, _su(fx, { ...base, tipId: OUTSIDER })).code).toBe("bad_target");
  });

  test("verification: the node-filled amount and author are bounded by the content record", () => {
    const fx = _fx();
    // A verification record naming someone other than the post's author.
    const wrongAuthor = _committed(fx, TX_TYPES.CONTENT_VERIFIED, {
      ctid: CTID, verifier_tip_id: OUTSIDER, verdict: "ORIGIN_CONFIRMED", weighted_delta: 2, author_tip_id: DISPUTER,
    });
    expect(_check(fx, _su(fx, { tipId: DISPUTER, delta: 2, reason: `Content verified (${CTID})`, related: wrongAuthor.tx_id })).code).toBe("bad_target");
    // A verification record with an inflated amount.
    const inflated = _committed(fx, TX_TYPES.CONTENT_VERIFIED, {
      ctid: CTID, verifier_tip_id: JURORS[0], verdict: "ORIGIN_CONFIRMED", weighted_delta: 900, author_tip_id: AUTHOR,
    });
    expect(_check(fx, _su(fx, { tipId: AUTHOR, delta: 900, reason: `Content verified (${CTID})`, related: inflated.tx_id })).code).toBe("bad_amount");
  });

  test("registration credit goes to the signer, within the base", () => {
    const fx = _fx();
    const reg = _committed(fx, TX_TYPES.REGISTER_CONTENT, { ctid: CTID, signer_tip_id: AUTHOR, origin_code: "OH" });
    const base = { tipId: AUTHOR, delta: REGISTER_CREDIT.BASE, reason: `${REGISTER_CREDIT.AWARD_REASON_PREFIX}${CTID}`, related: reg.tx_id };
    expect(_check(fx, _su(fx, base)).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...base, delta: REGISTER_CREDIT.BASE + 1 })).code).toBe("bad_amount");
    expect(_check(fx, _su(fx, { ...base, tipId: OUTSIDER })).code).toBe("bad_target");
  });

  test("dispute filing stake: disputer only, exact stake", () => {
    const fx = _fx();
    const base = { tipId: DISPUTER, delta: -DISPUTE.DISPUTER_STAKE, reason: `Dispute filing stake on ${CTID}`, related: fx.dispute.tx_id };
    expect(_check(fx, _su(fx, base)).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...base, tipId: AUTHOR })).code).toBe("bad_target");
    expect(_check(fx, _su(fx, { ...base, delta: -500 })).code).toBe("bad_amount");
  });

  test("jurors: summoned, on the recorded side, exact amount", () => {
    const fx = _fx();
    const adj = _adj(fx);
    const batch = [adj];
    const maj = { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason: `Jury majority vote on ${CTID}`, related: adj.tx_id };
    expect(_check(fx, _su(fx, maj), batch).ok).toBe(true);
    // Majority bonus claimed for the juror who voted with the minority.
    expect(_check(fx, _su(fx, { ...maj, tipId: JURORS[2] }), batch).code).toBe("bad_target");
    // Not summoned at all.
    expect(_check(fx, _su(fx, { ...maj, tipId: OUTSIDER }), batch).code).toBe("bad_target");
    expect(_check(fx, _su(fx, { ...maj, delta: 50 }), batch).code).toBe("bad_amount");
    const min = { tipId: JURORS[2], delta: -JURY.JUROR_MINORITY_PENALTY, reason: `Jury minority vote on ${CTID}`, related: adj.tx_id };
    expect(_check(fx, _su(fx, min), batch).ok).toBe(true);
    // A no-show penalty for a juror who did vote.
    const ns = { tipId: JURORS[0], delta: -JURY.JUROR_NO_REVEAL_PENALTY, reason: `Jury no-reveal on ${CTID}`, related: adj.tx_id };
    expect(_check(fx, _su(fx, ns), batch).code).toBe("bad_target");
  });

  test("verdict-bound outcomes need the matching verdict", () => {
    const fx = _fx();
    const dismissed = _adj(fx, { verdict: VERDICT.DISMISSED, author_score_delta: 0 });
    const upheld = { tipId: DISPUTER, delta: DISPUTE.DISPUTER_STAKE + DISPUTE.UPHELD_BONUS, reason: `Dispute upheld on ${CTID}`, related: dismissed.tx_id };
    expect(_check(fx, _su(fx, upheld), [dismissed]).code).toBe("bad_target");
    const pen = { tipId: AUTHOR, delta: -20, reason: `Author penalty: UPHELD on ${CTID}`, related: dismissed.tx_id };
    expect(_check(fx, _su(fx, pen), [dismissed]).code).toBe("bad_target");

    const adj = _adj(fx);
    expect(_check(fx, _su(fx, { ...upheld, related: adj.tx_id }), [adj]).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...pen, related: adj.tx_id }), [adj]).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...pen, delta: -200, related: adj.tx_id }), [adj]).code).toBe("bad_amount");
  });

  test("clean-record bonus: once per period, signed on the day it names, no cause", () => {
    const fx = _fx();
    const date = toIso(CERT).slice(0, 10);
    const dayStart = fromIso(`${date}T00:00:00Z`);
    const base = { tipId: AUTHOR, delta: REPUTATION.CLEAN_PERIOD_BONUS, reason: `clean_record_bonus:${date}`, ctid: null };
    // No OH or AA registration in the window yet.
    expect(_check(fx, _su(fx, base)).code).toBe("bad_target");
    _committed(fx, TX_TYPES.REGISTER_CONTENT, { ctid: CTID, signer_tip_id: AUTHOR, origin_code: "OH" }, dayStart - 20 * DAY);
    expect(_check(fx, _su(fx, base)).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...base, delta: 100 })).code).toBe("bad_amount");
    expect(_check(fx, _su(fx, { ...base, ctid: CTID })).code).toBe("bad_cause");
    expect(_check(fx, _su(fx, { ...base, reason: "clean_record_bonus:2026-06-01" })).code).toBe("stale_date");
    // Dated back to slip under an earlier bonus.
    expect(_check(fx, _su(fx, { ...base, timestamp: dayStart - 100 * DAY })).code).toBe("stale_date");
    // The day before still counts (a round that crosses midnight).
    const prev = toIso(dayStart - DAY).slice(0, 10);
    expect(_check(fx, _su(fx, { ...base, reason: `clean_record_bonus:${prev}`, timestamp: dayStart - 60_000 })).ok).toBe(true);
    // Too new an identity.
    fx.dag.saveIdentity({ ...fx.dag.getIdentity(OUTSIDER), registered_at: dayStart - 10 * DAY });
    expect(_check(fx, _su(fx, { ...base, tipId: OUTSIDER })).code).toBe("bad_target");
    // A bonus inside the last period already counts.
    _committed(fx, TX_TYPES.REGISTER_CONTENT, { ctid: "tip://c/OH-d1", signer_tip_id: DISPUTER, origin_code: "AA" }, dayStart - 20 * DAY);
    expect(_check(fx, _su(fx, { ...base, tipId: DISPUTER })).ok).toBe(true);
    _committed(fx, TX_TYPES.SCORE_UPDATE, { tip_id: DISPUTER, delta: REPUTATION.CLEAN_PERIOD_BONUS, reason: "clean_record_bonus:2026-11-01", ctid: null }, dayStart - 30 * DAY);
    expect(_check(fx, _su(fx, { ...base, tipId: DISPUTER })).code).toBe("bad_target");
    // An UPHELD verdict against the author inside the window disqualifies.
    _committed(fx, TX_TYPES.ADJUDICATION_RESULT, { ctid: CTID, verdict: VERDICT.UPHELD, author_tip_id: AUTHOR, disputer_tip_id: DISPUTER }, dayStart - 5 * DAY);
    expect(_check(fx, _su(fx, base)).code).toBe("bad_target");
  });

  test("what the clean-record trigger proposes passes, and commits after the start time", () => {
    const fx = _fx();
    const dayStart = Math.floor(CERT / DAY) * DAY;
    _committed(fx, TX_TYPES.REGISTER_CONTENT, { ctid: CTID, signer_tip_id: AUTHOR, origin_code: "OH" }, dayStart - 20 * DAY);
    _committed(fx, TX_TYPES.REGISTER_CONTENT, { ctid: "tip://c/AA-j1", signer_tip_id: JURORS[0], origin_code: "AA" }, dayStart - 3 * DAY);
    const proposed = [];
    const trigger = createCleanRecordTrigger({ dag: fx.dag, scoring: fx.scoring, config: fx.config, submitBatch: (txs) => proposed.push(...txs) });
    trigger.checkPending(CERT);
    expect(proposed.map(t => t.data.tip_id).sort()).toEqual([AUTHOR, JURORS[0]].sort());
    for (const t of proposed) expect(_check(fx, t)).toEqual({ ok: true, family: "clean_record" });
    const r = fx.handler.commitOrderedTxs(proposed, 10, { certTimestamp: CERT + 60_000 });
    expect(r.committed).toBe(proposed.length);
  });

  test("two clean-record bonuses for one identity in one batch: only the first", () => {
    const fx = _fx();
    const date = toIso(CERT).slice(0, 10);
    const dayStart = fromIso(`${date}T00:00:00Z`);
    const prev = toIso(dayStart - DAY).slice(0, 10);
    _committed(fx, TX_TYPES.REGISTER_CONTENT, { ctid: CTID, signer_tip_id: AUTHOR, origin_code: "OH" }, dayStart - 20 * DAY);
    const chk = createScoreCauseCheck({ dag: fx.dag });
    const ctx = { certTimestamp: CERT, memo: {}, findCause: () => null };
    const a = _su(fx, { tipId: AUTHOR, delta: REPUTATION.CLEAN_PERIOD_BONUS, reason: `clean_record_bonus:${date}`, ctid: null });
    const b = _su(fx, { tipId: AUTHOR, delta: REPUTATION.CLEAN_PERIOD_BONUS, reason: `clean_record_bonus:${prev}`, ctid: null, timestamp: dayStart - 60_000 });
    expect(chk.check(a, ctx).ok).toBe(true);
    expect(chk.check(b, ctx).code).toBe("bad_target");
  });

  test("reviewer dismissal bonus goes to the reviewer on that record", () => {
    const fx = _fx();
    const dis = _committed(fx, TX_TYPES.PRESCAN_REVIEW_DISMISSED, { review_id: "rv1", reviewer_tip_id: OUTSIDER });
    const base = { tipId: OUTSIDER, delta: REVIEWER.CORRECT_BONUS, reason: "review_dismissed:rv1", ctid: null, related: dis.tx_id };
    expect(_check(fx, _su(fx, base)).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...base, tipId: AUTHOR })).code).toBe("bad_target");
    expect(_check(fx, _su(fx, { ...base, reason: "review_dismissed:rv2" })).code).toBe("bad_target");
  });

  test("no-show penalties: summoned, no recorded vote, and the commit matches the kind", () => {
    const fx = _fx();
    _committed(fx, TX_TYPES.JURY_VOTE_COMMIT, { ctid: CTID, juror_tip_id: JURORS[2], commitment: shake256("c2") });
    const adj = _adj(fx, { juror_votes: [
      { juror_tip_id: JURORS[0], vote: VOTE.MISMATCH }, { juror_tip_id: JURORS[1], vote: VOTE.MISMATCH },
    ] });
    const ns = { tipId: JURORS[2], delta: -JURY.JUROR_NO_REVEAL_PENALTY, reason: `Jury no-reveal on ${CTID}`, related: adj.tx_id };
    expect(_check(fx, _su(fx, ns), [adj]).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...ns, tipId: OUTSIDER }), [adj]).code).toBe("bad_target");
    // It committed, so it is a no-reveal, never the cheaper no-commit and never twice.
    const nc = { tipId: JURORS[2], delta: -JURY.JUROR_NO_COMMIT_PENALTY, reason: `Jury no-commit on ${CTID}`, related: adj.tx_id };
    expect(_check(fx, _su(fx, nc), [adj]).code).toBe("bad_target");
    // A juror who voted cannot be charged as a no-show.
    expect(_check(fx, _su(fx, { ...nc, tipId: JURORS[0] }), [adj]).code).toBe("bad_target");
    // The escalation record is not a cause: it carries no vote list.
    const esc = _committed(fx, TX_TYPES.APPEAL_FILED, { ctid: CTID, appellant_tip_id: "SYSTEM_AUTO_ESCALATION", stake: 0 });
    expect(_check(fx, _su(fx, { ...nc, tipId: JURORS[0], related: esc.tx_id })).code).toBe("bad_cause");
  });

  test("refunds and juror payouts need the verdict that pays them", () => {
    const fx = _fx();
    const dismissed = _adj(fx, { verdict: VERDICT.DISMISSED, author_score_delta: 0 });
    const refund = { tipId: DISPUTER, delta: DISPUTE.DISPUTER_STAKE, reason: `Dispute refunded (terminal no-quorum) on ${CTID}`, related: dismissed.tx_id };
    expect(_check(fx, _su(fx, refund), [dismissed]).code).toBe("bad_target");
    const nq = _adj(fx, { verdict: VERDICT.NO_QUORUM, terminal: true, author_score_delta: 0 });
    expect(_check(fx, _su(fx, { ...refund, related: nq.tx_id }), [nq]).ok).toBe(true);
    const maj = { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason: `Jury majority vote on ${CTID}`, related: nq.tx_id };
    expect(_check(fx, _su(fx, maj), [nq]).code).toBe("bad_target");

    _committed(fx, TX_TYPES.APPEAL_FILED, { ctid: CTID, appellant_tip_id: AUTHOR, stake: APPEAL.APPELLANT_STAKE });
    const lost = _signed(fx, TX_TYPES.APPEAL_RESULT, { ctid: CTID, verdict: VERDICT.UPHELD, overturned: false, author_tip_id: AUTHOR, disputer_tip_id: DISPUTER });
    const ap = { tipId: AUTHOR, delta: APPEAL.APPELLANT_STAKE, reason: `Appeal stake refunded (no result) on ${CTID}`, related: lost.tx_id };
    expect(_check(fx, _su(fx, ap), [lost]).code).toBe("bad_target");
    const def = _signed(fx, TX_TYPES.APPEAL_RESULT, { ctid: CTID, verdict: VERDICT.DISMISSED, overturned: false, defaulted: true, stage2_verdict: VERDICT.UPHELD, author_tip_id: AUTHOR, disputer_tip_id: DISPUTER });
    expect(_check(fx, _su(fx, { ...ap, related: def.tx_id }), [def]).ok).toBe(true);
    // The disputer was settled at Stage 2; a defaulted appeal does not refund them again.
    expect(_check(fx, _su(fx, { ...refund, related: def.tx_id }), [def]).code).toBe("bad_target");
    const defNq = _signed(fx, TX_TYPES.APPEAL_RESULT, { ctid: CTID, verdict: VERDICT.DISMISSED, overturned: false, defaulted: true, stage2_verdict: VERDICT.NO_QUORUM, author_tip_id: AUTHOR, disputer_tip_id: DISPUTER });
    expect(_check(fx, _su(fx, { ...refund, related: defNq.tx_id }), [defNq]).ok).toBe(true);
  });

  test("experts are checked against the appeal summons, not the jury", () => {
    const fx = _fx();
    _committed(fx, TX_TYPES.JURY_SUMMONS, { ctid: CTID, juror_tip_id: OUTSIDER, is_appeal: true, commit_deadline: T0 + DAY, reveal_deadline: T0 + 2 * DAY });
    const apr = _signed(fx, TX_TYPES.APPEAL_RESULT, {
      ctid: CTID, verdict: VERDICT.UPHELD, overturned: false, author_tip_id: AUTHOR, disputer_tip_id: DISPUTER,
      expert_votes: [{ juror_tip_id: OUTSIDER, vote: VOTE.MISMATCH }], original_author_delta: -20, overturn_author_delta: 0,
    });
    const ok = { tipId: OUTSIDER, delta: JURY.EXPERT_MAJORITY_BONUS, reason: `Expert majority vote on ${CTID}`, related: apr.tx_id };
    expect(_check(fx, _su(fx, ok), [apr]).ok).toBe(true);
    // A stage-2 juror is not an expert.
    const ns = { tipId: JURORS[0], delta: -JURY.EXPERT_NO_REVEAL_PENALTY, reason: `Expert no-reveal on ${CTID}`, related: apr.tx_id };
    expect(_check(fx, _su(fx, ns), [apr]).code).toBe("bad_target");
  });

  test("reviewer bonus on an accepted correction goes to that review's reviewer", () => {
    const fx = _fx();
    fx.dag.savePrescanReview({
      review_id: "rv9", ctid: CTID, creator_tip_id: AUTHOR, assigned_reviewer: OUTSIDER,
      triggered_at_round: 1, state: "confirmed",
    });
    const upd = _committed(fx, TX_TYPES.UPDATE_ORIGIN, { ctid: CTID, old_origin_code: "OH", new_origin_code: "AA", author_tip_id: AUTHOR });
    const rev = { tipId: OUTSIDER, delta: REVIEWER.CORRECT_BONUS, reason: "review_accepted_private:rv9", related: upd.tx_id };
    expect(_check(fx, _su(fx, rev)).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...rev, tipId: AUTHOR })).code).toBe("bad_target");
    const acc = { tipId: AUTHOR, delta: REVIEWER.ACCEPT_CORRECTION_SCORE_DELTA, reason: "accept_correction:rv9", related: upd.tx_id };
    expect(_check(fx, _su(fx, acc)).ok).toBe(true);
    expect(_check(fx, _su(fx, { ...acc, tipId: OUTSIDER })).code).toBe("bad_target");
  });

  test("a clean-record date that is not a real day is refused", () => {
    const fx = _fx();
    const r = _check(fx, _su(fx, { tipId: AUTHOR, delta: REPUTATION.CLEAN_PERIOD_BONUS, reason: "clean_record_bonus:2026-02-31", ctid: null }));
    expect(r.ok).toBe(false);
  });

  test("malformed input never throws", () => {
    const fx = _fx();
    const chk = createScoreCauseCheck({ dag: fx.dag });
    const ctx = { certTimestamp: CERT, memo: {}, findCause: () => null };
    for (const data of [undefined, {}, { tip_id: AUTHOR }, { tip_id: AUTHOR, delta: "5" },
      { tip_id: AUTHOR, delta: 5, reason: 42 }, { tip_id: AUTHOR, delta: 5, reason: "clean_record_bonus:xx" }]) {
      expect(() => chk.check({ tx_type: TX_TYPES.SCORE_UPDATE, data }, ctx)).not.toThrow();
      expect(chk.check({ tx_type: TX_TYPES.SCORE_UPDATE, data }, ctx).ok).toBe(false);
    }
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe("commit handler", () => {
  test("after the start time a forged score change is refused and the score is untouched", () => {
    const fx = _fx();
    const before = fx.dag.getScore(OUTSIDER).score;
    const forged = _su(fx, { tipId: OUTSIDER, delta: 400, reason: "manual adjustment", ctid: null });
    const r = fx.handler.commitOrderedTxs([forged], 10, { certTimestamp: CERT });
    expect(r).toEqual({ committed: 0, dropped: 1 });
    expect(fx.dag.getScore(OUTSIDER).score).toBe(before);
    expect(fx.dag.getTx(forged.tx_id)).toBeFalsy();
    expect(fx.handler.metrics().score_cause_rejected).toBe(1);
  });

  test("a backdated signer timestamp does not escape: the round's certificate time decides", () => {
    const fx = _fx();
    const forged = _su(fx, { tipId: OUTSIDER, delta: 400, reason: "manual adjustment", ctid: null, timestamp: T0 });
    const r = fx.handler.commitOrderedTxs([forged], 10, { certTimestamp: CERT });
    expect(r.committed).toBe(0);
  });

  test("before the start time it is only counted, never refused", () => {
    const fx = _fx({ enforceFrom: CERT + DAY });
    const before = fx.dag.getScore(OUTSIDER).score;
    const forged = _su(fx, { tipId: OUTSIDER, delta: 5, reason: "manual adjustment", ctid: null });
    const r = fx.handler.commitOrderedTxs([forged], 10, { certTimestamp: CERT });
    expect(r.committed).toBe(1);
    expect(fx.dag.getScore(OUTSIDER).score).toBe(before + 5);
    expect(fx.handler.metrics().score_cause_rejected).toBe(0);
  });

  test("the mainnet start time is 2026-12-16 15:00 UTC", () => {
    expect(SCORE_CAUSE_CHECK_ACTIVATION_MS).toBe(fromIso("2026-12-16T15:00:00Z"));
  });

  test("a verdict and its score changes in one batch commit together", () => {
    const fx = _fx();
    const adj = _adj(fx);
    const su = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason: `Jury majority vote on ${CTID}`, related: adj.tx_id });
    const before = fx.dag.getScore(JURORS[0]).score;
    const r = fx.handler.commitOrderedTxs([adj, su], 10, { certTimestamp: CERT });
    expect(r.committed).toBe(2);
    expect(fx.dag.getScore(JURORS[0]).score).toBe(before + JURY.JUROR_MAJORITY_BONUS);
  });

  test("a score change ordered before its cause in the same batch still commits", () => {
    const fx = _fx();
    const adj = _adj(fx);
    const su = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason: `Jury majority vote on ${CTID}`, related: adj.tx_id, nodeIndex: 1 });
    const r = fx.handler.commitOrderedTxs([su, adj], 10, { certTimestamp: CERT });
    expect(r.committed).toBe(2);
    expect(fx.dag.getTx(su.tx_id)).toBeTruthy();
  });

  test("a score change whose later cause is refused is refused too", () => {
    const fx = _fx();
    // A verdict already exists for this ctid, so a second one is refused.
    _committed(fx, TX_TYPES.ADJUDICATION_RESULT, { ctid: CTID, verdict: VERDICT.UPHELD, author_tip_id: AUTHOR, disputer_tip_id: DISPUTER });
    const adj2 = _adj(fx);
    const su = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason: `Jury majority vote on ${CTID}`, related: adj2.tx_id });
    const before = fx.dag.getScore(JURORS[0]).score;
    const r = fx.handler.commitOrderedTxs([su, adj2], 10, { certTimestamp: CERT });
    expect(r.committed).toBe(0);
    expect(fx.dag.getScore(JURORS[0]).score).toBe(before);
  });

  test("a change whose cause is not yet confirmed never takes the slot of one whose cause is", () => {
    const fx = _fx();
    const adj0 = _committed(fx, TX_TYPES.ADJUDICATION_RESULT, {
      ctid: CTID, verdict: VERDICT.UPHELD, author_tip_id: AUTHOR, disputer_tip_id: DISPUTER, author_score_delta: -20,
      juror_votes: [{ juror_tip_id: JURORS[0], vote: VOTE.MISMATCH }, { juror_tip_id: JURORS[1], vote: VOTE.MISMATCH }, { juror_tip_id: JURORS[2], vote: VOTE.MATCH }],
    });
    const adj2 = _adj(fx);                       // refused: a verdict exists
    const reason = `Jury majority vote on ${CTID}`;
    const suLater = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason, related: adj2.tx_id, nodeIndex: 1 });
    const suGood = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason, related: adj0.tx_id });
    const before = fx.dag.getScore(JURORS[0]).score;
    fx.handler.commitOrderedTxs([suLater, suGood, adj2], 10, { certTimestamp: CERT });
    expect(fx.dag.getTx(suGood.tx_id)).toBeTruthy();
    expect(fx.dag.getTx(suLater.tx_id)).toBeFalsy();
    expect(fx.dag.getScore(JURORS[0]).score).toBe(before + JURY.JUROR_MAJORITY_BONUS);
  });

  test("a score change whose cause has not reached the chain yet waits, then commits with it", () => {
    const fx = _fx();
    const requeued = [];
    const handler = createCommitHandler({ dag: fx.dag, scoring: fx.scoring, config: fx.config, mempool: { addFront: (t) => requeued.push(t) } });
    const adj = _adj(fx);
    const su = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason: `Jury majority vote on ${CTID}`, related: adj.tx_id });
    expect(handler.commitOrderedTxs([su], 10, { certTimestamp: CERT })).toEqual({ committed: 0, dropped: 0 });
    expect(requeued.map(t => t.tx_id)).toEqual([su.tx_id]);
    const before = fx.dag.getScore(JURORS[0]).score;
    expect(handler.commitOrderedTxs([adj], 11, { certTimestamp: CERT + 1000 }).committed).toBe(1);
    expect(handler.commitOrderedTxs([su], 12, { certTimestamp: CERT + 2000 }).committed).toBe(1);
    expect(fx.dag.getScore(JURORS[0]).score).toBe(before + JURY.JUROR_MAJORITY_BONUS);
  });

  test("the node that signed a waiting score change puts it first, another node last", () => {
    const fx = _fx();
    const back = [];
    const handler = createCommitHandler({ dag: fx.dag, scoring: fx.scoring, config: fx.config, mempool: { addFront: (t) => back.push(["first", t.data.node_id]), addLast: (t) => back.push(["last", t.data.node_id]) } });
    const su = [0, 1].map((nodeIndex) => _su(fx, { tipId: JURORS[nodeIndex], delta: JURY.JUROR_MAJORITY_BONUS, reason: `Jury majority vote on ${CTID}`, related: shake256("later"), nodeIndex }));
    expect(handler.commitOrderedTxs(su, 10, { certTimestamp: CERT })).toEqual({ committed: 0, dropped: 0 });
    expect(back).toEqual([["first", "tip://node/n1"], ["last", "tip://node/n2"]]);
  });

  test("the wait runs out after an hour, and a taken slot never waits", () => {
    const fx = _fx();
    const requeued = [];
    const handler = createCommitHandler({ dag: fx.dag, scoring: fx.scoring, config: fx.config, mempool: { addFront: (t) => requeued.push(t) } });
    const su = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason: `Jury majority vote on ${CTID}`, related: shake256("never") });
    expect(handler.commitOrderedTxs([su], 10, { certTimestamp: su.timestamp + 61 * 60_000 })).toEqual({ committed: 0, dropped: 1 });
    expect(requeued).toEqual([]);
  });

  test("two nodes' verdict batches in one round: the juror is paid once, from the winning verdict", () => {
    const fx = _fx();
    const a = _adj(fx, {}, { nodeIndex: 0 });
    const b = _adj(fx, {}, { nodeIndex: 1 });
    const reason = `Jury majority vote on ${CTID}`;
    const suA = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason, related: a.tx_id, nodeIndex: 0 });
    const suB = _su(fx, { tipId: JURORS[0], delta: JURY.JUROR_MAJORITY_BONUS, reason, related: b.tx_id, nodeIndex: 1 });
    const before = fx.dag.getScore(JURORS[0]).score;
    // The losing verdict's score change is ordered first; it must not take
    // the dedup slot from the winner's.
    fx.handler.commitOrderedTxs([a, b, suB, suA], 10, { certTimestamp: CERT });
    expect(fx.dag.getScore(JURORS[0]).score).toBe(before + JURY.JUROR_MAJORITY_BONUS);
    expect(fx.dag.getTx(suA.tx_id)).toBeTruthy();
    expect(fx.dag.getTx(suB.tx_id)).toBeFalsy();
  });
});

describe("from the records round a score change is judged on the record it names, not on a copy under its id", () => {
  const ACT = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND", REC = "TIP_DETERMINISTIC_COMMIT_RECORDS_ROUND";
  beforeEach(() => { process.env[ACT] = "101"; jest.spyOn(Date, "now").mockReturnValue(CERT + 1000); });
  afterEach(() => { jest.restoreAllMocks(); delete process.env[ACT]; delete process.env[REC]; });

  test.each([[["wrong", "copy", "verdict"]], [["copy", "wrong", "verdict"]], [["copy", "due", "verdict"]], [["due", "copy", "verdict"]], [["due", "verdict", "copy"]]])("%j", (order) => {
    const outcome = (names) => {
      const fx = _fx();
      const verdict = _adj(fx, { verdict: VERDICT.DISMISSED, author_score_delta: 0, match_count: 2, mismatch_count: 0 });
      const copy = { ...verdict, data: { ...verdict.data, verdict: VERDICT.UPHELD, author_score_delta: -500 }, signature: "00" };
      const wrong = _su(fx, { tipId: AUTHOR, delta: -500, reason: `Author penalty: UPHELD on ${CTID}`, related: verdict.tx_id, nodeIndex: 1 });
      const due = _su(fx, { tipId: AUTHOR, delta: DISPUTE.VINDICATION_BONUS, reason: `Dispute vindication on ${CTID}`, related: verdict.tx_id });
      const all = { verdict, copy, wrong, due };
      fx.handler.commitOrderedTxs(names.map((n) => all[n]), 201, { certTimestamp: CERT });
      return { verdict: !!fx.dag.getTx(verdict.tx_id), wrong: !!fx.dag.getTx(wrong.tx_id), due: !!fx.dag.getTx(due.tx_id) };
    };
    const got = outcome(order);
    expect(got).toEqual({ verdict: true, wrong: false, due: order.includes("due") });
    expect(got).toEqual(outcome(order.filter((n) => n !== "copy")));
  });
});
