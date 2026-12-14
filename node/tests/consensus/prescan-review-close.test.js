/**
 * @file tests/consensus/prescan-review-close.test.js
 * @description No reviewer decided (PRESCAN_REVIEW_CLOSED). From
 * PRESCAN_REVIEW_CAP.CLOSE_ACTIVATION_MS a post at the no-show cap closes
 * with no penalty and no dispute, and the same node-signed tx closes cap
 * auto-confirms made before it: one still in the creator window, and one
 * escalated to an auto dispute that never got a jury (the stuck mainnet
 * shape: duplicate confirm slots and duplicate auto disputes included).
 * Also: an older finished jury, copies from two nodes at different rounds,
 * a close aimed at a reviewer's own confirm, and the creator's hand
 * escalation of a cap review, which has no reviewer to dispute.
 * Runs on the memory store and on SQLite.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const fs = require("fs");
const os = require("os");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, shake256 } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { createPrescanReviewTrigger } = require(path.join(SRC, "consensus", "prescan-review-trigger"));
const closedSchema = require(path.join(SRC, "schemas", "prescan-review-closed"));
const { createDisputeService } = require(path.join(SRC, "services", "dispute-service"));
const { createOversightService } = require(path.join(SRC, "services", "oversight-service"));
const {
  TX_TYPES, PRESCAN_REVIEW_STATES, CONTENT_STATUS, RECUSAL_REASONS, PRESCAN_REVIEW_CAP,
} = require(path.join(SHARED, "constants"));
const { seedAnchorTx } = require(path.join(__dirname, "..", "helpers", "seed-anchor-tx"));
const { REVIEWER } = require(path.join(SHARED, "protocol-constants"));

beforeAll(async () => { await initCrypto(); });

const DAY = 24 * 3600 * 1000;
const NODE_1 = "tip://node/n1";
const NODE_2 = "tip://node/n2";
const VP_ID = "tip://vp/v1";
const CREATOR = "tip://id/US-cccccccccccccccc";
const REVIEWER_1 = "tip://id/US-1111aaaa1111aaaa";
const CTID = "tip://c/OH-11111111111111-0001";
const CAP_ACTIVATION = 1_800_000_000_000;
const CLOSE_ACTIVATION = CAP_ACTIVATION + 10 * DAY;
const T0 = CAP_ACTIVATION - 30 * DAY;
// Keys must already be valid at the emitted tx's wall-clock timestamp.
const REG = 1767225600000;

const tmpDirs = [];
afterAll(() => { for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true }); });

function _setup({ sqlite = false } = {}) {
  const creatorKp = generateMLDSAKeypair();
  let dbPath = ":memory:";
  if (sqlite) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-review-close-"));
    tmpDirs.push(dir);
    dbPath = path.join(dir, "dag.db");
  }
  const dag = initDAG({ dbPath });
  const kp1 = generateMLDSAKeypair();
  const kp2 = generateMLDSAKeypair();
  dag.saveNode({ node_id: NODE_1, name: "n1", public_key: kp1.publicKey, status: "active", registered_at: REG });
  dag.saveNode({ node_id: NODE_2, name: "n2", public_key: kp2.publicKey, status: "active", registered_at: REG });
  dag.saveVP({ vp_id: VP_ID, name: "VP", jurisdiction: "US", jurisdiction_tier: "green", public_key: "00", status: "active", registered_at: REG });
  dag.saveIdentity({
    tip_id: CREATOR, region: "US", public_key: creatorKp.publicKey, root_public_key: "00",
    vp_id: VP_ID, verification_tier: "T1", founding: false, status: "active", reviewer_consent: false,
    registered_at: REG, tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: CREATOR }),
  });
  dag.saveIdentity({
    tip_id: REVIEWER_1, region: "US", public_key: "00", root_public_key: "00",
    vp_id: VP_ID, verification_tier: "T1", founding: false, status: "active", reviewer_consent: true,
    registered_at: REG, tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: REVIEWER_1 }),
  });

  const gates = { prescanReviewCapActivationMs: CAP_ACTIVATION, prescanReviewCloseActivationMs: CLOSE_ACTIVATION };
  const config1 = { nodeId: NODE_1, nodeRegisteredId: NODE_1, nodePrivateKey: kp1.privateKey, ...gates };
  const config2 = { nodeId: NODE_2, nodeRegisteredId: NODE_2, nodePrivateKey: kp2.privateKey, ...gates };
  const scoring = initScoring(dag, config1);
  dag.setScore(REVIEWER_1, 900, 0, REG);

  const submitted = [];
  const submitted2 = [];
  const trigger = createPrescanReviewTrigger({ dag, scoring, config: config1, submitTx: (tx) => { submitted.push(tx); } });
  const trigger2 = createPrescanReviewTrigger({ dag, scoring, config: config2, submitTx: (tx) => { submitted2.push(tx); } });
  const commitHandler = createCommitHandler({ dag, scoring, config: config1, nodeId: NODE_1 });

  let round = 100;
  function commit(txs, certTimestamp) {
    round++;
    return commitHandler.commitOrderedTxs(txs, round, { certTimestamp });
  }
  function take(list, type) {
    const out = list.filter(t => t.tx_type === type);
    list.length = 0;
    return out;
  }

  dag.saveContent({
    ctid: CTID, origin_code: "OH", content_hash: "ab".repeat(32),
    author_tip_id: CREATOR, signer_tip_id: CREATOR,
    authors: [{ tip_id: CREATOR, key_mode: "attribution", role: "byline", signed: false, tip_id_type: "personal" }],
    attribution_mode: "self", extras: {}, cna_version: "CNA-2.2",
    status: CONTENT_STATUS.REGISTERED,
    prescan_flagged: true, prescan_probability: 0.99, prescan_tier: "critical",
    prescan_status: "completed", prescan_completed_at: T0, override: true,
    registered_at: T0, registered_urls: [], tx_id: shake256(`c:${CTID}`),
  });
  for (let i = 0; i < PRESCAN_REVIEW_CAP.MAX_NO_SHOWS; i++) {
    dag.savePrescanReview({
      review_id: `pr_noshow_${i}`, ctid: CTID, creator_tip_id: CREATOR, assigned_reviewer: `tip://id/US-${String(i).padStart(16, "0")}`,
      triggered_at_round: 10 + i, triggered_at_ms: T0 + i * 1000, decided_at_round: 11 + i,
      state: PRESCAN_REVIEW_STATES.RECUSED, decision_note: RECUSAL_REASONS.SLA_EXPIRED,
    });
  }

  // The mainnet shape made before the close activation: three cap
  // auto-confirm slots committed together, then two auto disputes from two
  // nodes, each escalating one slot and leaving the third confirmed.
  function stuckInDispute() {
    for (const r of [200, 201, 202]) trigger.checkPending(CAP_ACTIVATION, r);
    const confirms = take(submitted, TX_TYPES.PRESCAN_REVIEW_CONFIRMED);
    expect(confirms).toHaveLength(3);
    expect(commit(confirms, CAP_ACTIVATION + 60_000).committed).toBe(3);

    const escalateAt = CAP_ACTIVATION + 60_000 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 1000;
    trigger.checkPending(escalateAt, 300);
    trigger2.checkPending(escalateAt, 300);
    const [d1] = take(submitted, TX_TYPES.CONTENT_DISPUTED);
    const [d2] = take(submitted2, TX_TYPES.CONTENT_DISPUTED);
    expect(commit([d1], escalateAt + 1000).committed).toBe(1);
    expect(commit([d2], escalateAt + 6000).committed).toBe(1);
    expect(dag.getContent(CTID).status).toBe(CONTENT_STATUS.DISPUTED);
    const states = dag.getPrescanReviewsByCtid(CTID).filter(closedSchema.isCapSlot).map(r => r.state).sort();
    expect(states).toEqual([
      PRESCAN_REVIEW_STATES.CONFIRMED, PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE, PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE,
    ]);
    return { d1, d2, escalateAt };
  }

  return { dag, scoring, commit, take, submitted, submitted2, trigger, trigger2, stuckInDispute, creatorKp, config1 };
}

describe.each([["memory", false], ["sqlite", true]])("review close, no reviewer decided (%s store)", (_label, sqlite) => {

  test("at the cap after the close activation the node closes the review instead of confirming it", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CLOSE_ACTIVATION, 500);
    expect(fx.submitted.map(t => t.tx_type)).toEqual([TX_TYPES.PRESCAN_REVIEW_CLOSED]);
    const tx = fx.submitted[0];
    expect(tx.data).toEqual({
      review_id: closedSchema.closeReviewId(CTID), ctid: CTID, creator_tip_id: CREATOR, node_id: NODE_1,
    });
    expect(typeof tx.signature).toBe("string");
    expect(closedSchema.verifyTx(tx, fx.dag)).toEqual({ ok: true });
  });

  test("before the close activation the cap still auto-confirms", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CLOSE_ACTIVATION - 1, 500);
    expect(fx.submitted.map(t => t.tx_type)).toEqual([TX_TYPES.PRESCAN_REVIEW_CONFIRMED]);
  });

  test("commit closes the review: post stays registered, no score change, no re-trigger, no dispute later", () => {
    const fx = _setup({ sqlite });
    const before = fx.scoring.getScore(CREATOR).score;
    fx.trigger.checkPending(CLOSE_ACTIVATION, 500);
    const [tx] = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(fx.commit([tx], CLOSE_ACTIVATION + 1000).committed).toBe(1);

    expect(fx.dag.getPrescanReview(tx.data.review_id)).toMatchObject({
      ctid: CTID, state: PRESCAN_REVIEW_STATES.CLOSED_NO_DECISION, assigned_reviewer: null,
      decision_note: PRESCAN_REVIEW_CAP.AUTO_DECISION_NOTE,
    });
    expect(fx.dag.getContent(CTID).status).toBe(CONTENT_STATUS.REGISTERED);
    expect(fx.dag.getOpenPrescanReviewByCtid(CTID)).toBeNull();
    expect(fx.scoring.getScore(CREATOR).score).toBe(before);

    fx.trigger.checkPending(CLOSE_ACTIVATION + 2000, 501);
    fx.trigger.checkPending(CLOSE_ACTIVATION + 3 * DAY, 502);
    expect(fx.submitted).toEqual([]);
  });

  test("copies from several nodes collide: one commits, the rest are refused in the batch and after it", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CLOSE_ACTIVATION, 500);
    fx.trigger2.checkPending(CLOSE_ACTIVATION, 500);
    const [a] = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    const [b] = fx.take(fx.submitted2, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(a.tx_id).not.toBe(b.tx_id);
    expect(a.data.review_id).toBe(b.data.review_id);

    expect(fx.commit([a, b], CLOSE_ACTIVATION + 1000)).toMatchObject({ committed: 1, dropped: 1 });
    fx.trigger2.checkPending(CLOSE_ACTIVATION + 1000, 501);
    expect(fx.submitted2).toEqual([]);
    expect(closedSchema.verifyTx(b, fx.dag)).toMatchObject({ ok: false, code: "review_exists" });
  });

  test("a cap case stuck in a jury-less auto dispute closes on the first tick after activation", () => {
    const fx = _setup({ sqlite });
    fx.stuckInDispute();

    // Nothing happens before activation: no close, no new dispute.
    fx.trigger.checkPending(CLOSE_ACTIVATION - 1, 600);
    expect(fx.submitted).toEqual([]);

    fx.trigger.checkPending(CLOSE_ACTIVATION, 601);
    const closes = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(closes).toHaveLength(1);
    expect(fx.commit(closes, CLOSE_ACTIVATION + 1000).committed).toBe(1);

    expect(fx.dag.getContent(CTID).status).toBe(CONTENT_STATUS.REGISTERED);
    const rows = fx.dag.getPrescanReviewsByCtid(CTID);
    expect(rows.filter(r => r.state === PRESCAN_REVIEW_STATES.CONFIRMED)).toEqual([]);
    expect(rows.filter(r => r.state === PRESCAN_REVIEW_STATES.CLOSED_NO_DECISION)).toHaveLength(2);
    expect(rows.filter(r => r.state === PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE)).toHaveLength(2);

    fx.trigger.checkPending(CLOSE_ACTIVATION + 2000, 602);
    fx.trigger.checkPending(CLOSE_ACTIVATION + 3 * DAY, 603);
    expect(fx.submitted).toEqual([]);
  });

  test("a cap auto-confirm still in the creator window closes, and never escalates", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CAP_ACTIVATION, 200);
    const confirms = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CONFIRMED);
    const confirmedAt = CLOSE_ACTIVATION - 3600_000;
    expect(fx.commit(confirms, confirmedAt).committed).toBe(1);
    expect(fx.dag.getContent(CTID).status).toBe(CONTENT_STATUS.PENDING_REVIEW);

    fx.trigger.checkPending(CLOSE_ACTIVATION, 601);
    const closes = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(closes).toHaveLength(1);
    expect(fx.commit(closes, CLOSE_ACTIVATION + 1000).committed).toBe(1);
    expect(fx.dag.getContent(CTID).status).toBe(CONTENT_STATUS.REGISTERED);
    expect(fx.dag.getPrescanReview(confirms[0].data.review_id).state).toBe(PRESCAN_REVIEW_STATES.CLOSED_NO_DECISION);

    fx.trigger.checkPending(confirmedAt + REVIEWER.CREATOR_DECISION_WINDOW_MS + 1000, 602);
    expect(fx.submitted).toEqual([]);
  });

  test("after activation commit refuses the cap auto-confirm and the auto dispute of a cap slot", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CAP_ACTIVATION, 200);
    const [confirm] = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CONFIRMED);
    expect(fx.commit([confirm], CLOSE_ACTIVATION)).toMatchObject({ committed: 0, dropped: 1 });

    const fx2 = _setup({ sqlite });
    fx2.trigger.checkPending(CAP_ACTIVATION, 200);
    const confirms = fx2.take(fx2.submitted, TX_TYPES.PRESCAN_REVIEW_CONFIRMED);
    fx2.commit(confirms, CAP_ACTIVATION + 60_000);
    fx2.trigger.checkPending(CAP_ACTIVATION + 60_000 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 1000, 300);
    const [dispute] = fx2.take(fx2.submitted, TX_TYPES.CONTENT_DISPUTED);
    expect(fx2.commit([dispute], CLOSE_ACTIVATION)).toMatchObject({ committed: 0, dropped: 1 });
    expect(fx2.dag.getContent(CTID).status).toBe(CONTENT_STATUS.PENDING_REVIEW);
  });

  test("an auto dispute built before activation but committed after the close is refused: the close stays final", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CAP_ACTIVATION, 200);
    const confirms = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CONFIRMED);
    expect(fx.commit(confirms, CLOSE_ACTIVATION - REVIEWER.CREATOR_DECISION_WINDOW_MS - 60_000).committed).toBe(1);

    fx.trigger.checkPending(CLOSE_ACTIVATION - 1000, 300);
    const [late] = fx.take(fx.submitted, TX_TYPES.CONTENT_DISPUTED);
    expect(late.data.source_review_id).toBe(confirms[0].data.review_id);

    fx.trigger2.checkPending(CLOSE_ACTIVATION, 301);
    const closes = fx.take(fx.submitted2, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(fx.commit(closes, CLOSE_ACTIVATION + 1000).committed).toBe(1);

    expect(fx.commit([late], CLOSE_ACTIVATION + 2000)).toMatchObject({ committed: 0, dropped: 1 });
    expect(fx.dag.getContent(CTID).status).toBe(CONTENT_STATUS.REGISTERED);
  });

  test("commit refuses a close before activation, with a foreign review_id, or on a case that is moving", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CLOSE_ACTIVATION, 500);
    const [tx] = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(fx.commit([tx], CLOSE_ACTIVATION - 1)).toMatchObject({ committed: 0, dropped: 1 });

    const forged = { ...tx, data: { ...tx.data, review_id: "pr_other" } };
    expect(closedSchema.verifyTx(forged, fx.dag)).toMatchObject({ ok: false, code: "review_id_invalid" });

    // An ordinary review is open: not a cap case.
    const fx2 = _setup({ sqlite });
    fx2.dag.savePrescanReview({
      review_id: "pr_open", ctid: CTID, creator_tip_id: CREATOR, assigned_reviewer: REVIEWER_1,
      triggered_at_round: 50, triggered_at_ms: CLOSE_ACTIVATION, state: PRESCAN_REVIEW_STATES.TRIGGERED,
    });
    fx2.dag.updateContentStatus(CTID, CONTENT_STATUS.PENDING_REVIEW);
    expect(closedSchema.verifyTx(tx, fx2.dag)).toMatchObject({ ok: false, code: "review_not_cap" });

    // A jury was seated on the auto dispute: it is moving, leave it alone.
    const fx3 = _setup({ sqlite });
    const { d1 } = fx3.stuckInDispute();
    expect(closedSchema.verifyTx(tx, fx3.dag)).toEqual({ ok: true });
    seedAnchorTx(fx3.dag, TX_TYPES.JURY_SUMMONS, { ctid: CTID, juror_tip_id: REVIEWER_1, is_appeal: false }, d1.timestamp + 1);
    expect(closedSchema.verifyTx(tx, fx3.dag)).toMatchObject({ ok: false, code: "dispute_has_jury" });
  });

  test("a person's dispute is never closed this way", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CLOSE_ACTIVATION, 500);
    const [tx] = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    fx.dag.updateContentStatus(CTID, CONTENT_STATUS.DISPUTED);
    seedAnchorTx(fx.dag, TX_TYPES.CONTENT_DISPUTED, { ctid: CTID, disputer_tip_id: REVIEWER_1, author_tip_id: CREATOR }, CLOSE_ACTIVATION);
    expect(closedSchema.verifyTx(tx, fx.dag)).toMatchObject({ ok: false, code: "dispute_not_cap" });
    fx.trigger.checkPending(CLOSE_ACTIVATION + 1000, 501);
    expect(fx.submitted).toEqual([]);
  });

  test("dispute views and oversight show the closed case as closed, duplicates included", () => {
    const fx = _setup({ sqlite });
    fx.stuckInDispute();
    const oversight = createOversightService({ dag: fx.dag, scoring: fx.scoring, config: {} });
    expect(oversight.snapshot({ now: CLOSE_ACTIVATION - 1 }).juries.map(j => j.ctid)).toEqual([CTID]);

    fx.trigger.checkPending(CLOSE_ACTIVATION, 601);
    fx.commit(fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED), CLOSE_ACTIVATION + 1000);

    const snap = oversight.snapshot({ now: CLOSE_ACTIVATION + 2000 });
    expect(snap.juries).toEqual([]);
    expect(snap.attention.filter(a => a.ctid === CTID)).toEqual([]);

    const disputes = createDisputeService({ dag: fx.dag, scoring: fx.scoring, config: {}, submitTx: () => {}, submitBatch: () => {} });
    const against = disputes.listDisputesForTipId(CREATOR).against_me;
    expect(against).toHaveLength(2);
    expect(against.map(d => d.status)).toEqual(["closed_no_decision", "closed_no_decision"]);
  });
});

// ── Older juries, copies from two nodes, reviewer slots, and the creator's
//    hand escalation of a cap review (no reviewer to dispute) ──────────────
const { createReviewService } = require(path.join(SRC, "services", "review-service"));
const { signBody } = require(path.join(SHARED, "crypto"));

describe.each([["memory", false], ["sqlite", true]])("review close: more cases (%s)", (_l, sqlite) => {
  function capWindow(fx, confirmedAt) {
    fx.trigger.checkPending(CAP_ACTIVATION, 200);
    const confirms = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CONFIRMED);
    expect(fx.commit(confirms, confirmedAt).committed).toBe(1);
    return confirms[0].data.review_id;
  }

  function creatorEscalates(fx, reviewId) {
    let batch = null;
    const svc = createReviewService({ dag: fx.dag, scoring: fx.scoring, config: fx.config1,
      submitTx: () => {}, submitBatch: (b) => { batch = b; } });
    const sig = signBody({ author_tip_id: CREATOR, ctid: CTID, review_id: reviewId }, fx.creatorKp.privateKey);
    let error = null;
    try { svc.dispute(reviewId, { author_tip_id: CREATOR, ctid: CTID, review_id: reviewId, signature: sig }); }
    catch (e) { error = e; }
    return { batch, error };
  }

  test("an older jury from a finished earlier dispute does not block the close", () => {
    const fx = _setup({ sqlite });
    const { d1 } = fx.stuckInDispute();
    seedAnchorTx(fx.dag, TX_TYPES.JURY_SUMMONS, { ctid: CTID, juror_tip_id: REVIEWER_1, is_appeal: false }, d1.timestamp - 10 * DAY);
    fx.trigger.checkPending(CLOSE_ACTIVATION, 601);
    const closes = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(closes).toHaveLength(1);
    expect(fx.commit(closes, CLOSE_ACTIVATION + 1000).committed).toBe(1);
  });

  test("two nodes at different rounds and times propose the same close; only one commits across batches", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CLOSE_ACTIVATION, 500);
    fx.trigger2.checkPending(CLOSE_ACTIVATION + 7000, 509);
    const [a] = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    const [b] = fx.take(fx.submitted2, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(a.data.review_id).toBe(b.data.review_id);
    expect(fx.commit([b], CLOSE_ACTIVATION + 8000).committed).toBe(1);
    expect(fx.commit([a], CLOSE_ACTIVATION + 9000)).toMatchObject({ committed: 0, dropped: 1 });
  });

  test("a close aimed at a reviewer's own confirm in its window is refused", () => {
    const fx = _setup({ sqlite });
    fx.trigger.checkPending(CLOSE_ACTIVATION, 500);
    const [tx] = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    fx.dag.savePrescanReview({
      review_id: "pr_rev", ctid: CTID, creator_tip_id: CREATOR, assigned_reviewer: REVIEWER_1,
      triggered_at_round: 50, triggered_at_ms: CLOSE_ACTIVATION, state: PRESCAN_REVIEW_STATES.CONFIRMED,
      confirmed_at_round: 51, confirmed_at_ms: CLOSE_ACTIVATION, suggested_origin: "AG",
      decision_note: PRESCAN_REVIEW_CAP.AUTO_DECISION_NOTE,
    });
    fx.dag.updateContentStatus(CTID, CONTENT_STATUS.PENDING_REVIEW);
    expect(closedSchema.verifyTx(tx, fx.dag)).toMatchObject({ ok: false, code: "review_not_cap" });
  });

  test("the creator cannot escalate a cap auto-confirm by hand: there is no reviewer to dispute", () => {
    const fx = _setup({ sqlite });
    const slot = capWindow(fx, CLOSE_ACTIVATION - 3600_000);
    const { batch, error } = creatorEscalates(fx, slot);
    expect(batch).toBeNull();
    expect(error).toMatchObject({ code: "review_has_no_reviewer" });
  });

  // The shape a node before this rule could commit: the creator's hand
  // escalation of a cap slot, no disputer, no jury.
  function seedCreatorEscalation(fx, slot, at) {
    fx.dag.updateContentStatus(CTID, CONTENT_STATUS.DISPUTED);
    fx.dag.savePrescanReview({ ...fx.dag.getPrescanReview(slot), state: PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE });
    return seedAnchorTx(fx.dag, TX_TYPES.CONTENT_DISPUTED, {
      ctid: CTID, auto: true, reason: "creator_disagrees_with_reviewer", disputer_tip_id: null,
      source_review_id: slot, escalated_by_tip_id: CREATOR, author_tip_id: CREATOR,
    }, at);
  }

  test("a creator's hand escalation of a cap slot that never got a jury closes at activation", () => {
    const fx = _setup({ sqlite });
    const slot = capWindow(fx, CLOSE_ACTIVATION - 3600_000);
    seedCreatorEscalation(fx, slot, CLOSE_ACTIVATION - 1800_000);
    fx.trigger.checkPending(CLOSE_ACTIVATION, 700);
    const closes = fx.take(fx.submitted, TX_TYPES.PRESCAN_REVIEW_CLOSED);
    expect(closes).toHaveLength(1);
    expect(fx.commit(closes, CLOSE_ACTIVATION + 1000).committed).toBe(1);
    expect(fx.dag.getContent(CTID).status).toBe(CONTENT_STATUS.REGISTERED);
  });

  test("the same hand escalation with a jury seated is left to the jury", () => {
    const fx = _setup({ sqlite });
    const slot = capWindow(fx, CLOSE_ACTIVATION - 3600_000);
    const at = CLOSE_ACTIVATION - 1800_000;
    seedCreatorEscalation(fx, slot, at);
    seedAnchorTx(fx.dag, TX_TYPES.JURY_SUMMONS, { ctid: CTID, juror_tip_id: REVIEWER_1, is_appeal: false }, at + 1);
    fx.trigger.checkPending(CLOSE_ACTIVATION, 700);
    expect(fx.submitted).toEqual([]);
    const tx = { tx_type: TX_TYPES.PRESCAN_REVIEW_CLOSED, data: {
      review_id: closedSchema.closeReviewId(CTID), ctid: CTID, creator_tip_id: CREATOR, node_id: NODE_1 } };
    expect(closedSchema.verifyTx(tx, fx.dag)).toMatchObject({ ok: false });
  });
});
