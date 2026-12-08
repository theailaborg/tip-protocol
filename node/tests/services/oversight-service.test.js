/**
 * @file tests/services/oversight-service.test.js
 * @description The operator's read-only oversight snapshot: who holds each
 * review, jury and expert panel seat, how long it has waited, what the
 * network does next, and which cases need a human. Builds the same DAG rows
 * and tx shapes the write paths emit and walks the service directly.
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
const { TX_TYPES, CONTENT_STATUS, PRESCAN_REVIEW_STATES, VERDICT } = require(path.join(SHARED, "constants"));
const { REVIEWER } = require(path.join(SHARED, "protocol-constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createReviewService } = require(path.join(SRC, "services", "review-service"));
const { createOversightService } = require(path.join(SRC, "services", "oversight-service"));

beforeAll(async () => { await initCrypto(); });

const HOUR = 3600000;
const NODE_ID = "tip://node/test";
const VP_ID = "tip://vp/v1";
const AUTHOR = "tip://id/US-aaaaaaaaaaaaaaaa";
const DISPUTER = "tip://id/US-dddddddddddddddd";
const REVIEWER_1 = "tip://id/US-1111111111111111";
const JURORS = Array.from({ length: 7 }, (_, i) => `tip://id/US-j${String(i).repeat(15)}`);
const EXPERTS = Array.from({ length: 5 }, (_, i) => `tip://id/US-e${String(i).repeat(15)}`);

function _setup() {
  const dag = initDAG({ dbPath: ":memory:" });
  const nodeKp = generateMLDSAKeypair();
  dag.saveNode({ node_id: NODE_ID, name: "test", public_key: nodeKp.publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveVP({ vp_id: VP_ID, name: "vp1", jurisdiction: "US", jurisdiction_tier: "green", public_key: "00", status: "active", registered_at: 1767225600000 });
  const now = nowMs();
  for (const tipId of [AUTHOR, DISPUTER, REVIEWER_1, ...JURORS, ...EXPERTS]) {
    dag.saveIdentity({
      tip_id: tipId, region: "US", public_key: "00", root_public_key: "00",
      vp_id: VP_ID, verification_tier: "T1", founding: false, status: "active",
      creator_name: tipId === REVIEWER_1 ? "Rita Reviewer" : null,
      reviewer_consent: tipId === REVIEWER_1,
      juror_consent: JURORS.includes(tipId),
      expert_consent: EXPERTS.includes(tipId),
      registered_at: 1767225600000, tx_id: shake256(`id:${tipId}`),
    });
    dag.setScore(tipId, EXPERTS.includes(tipId) ? 900 : 750, 0, now);
  }
  const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey, nodeVersion: "test" };
  const scoring = initScoring(dag, config);
  const reviewService = createReviewService({ dag, scoring, config, submitTx: () => {}, submitBatch: () => {} });
  const service = createOversightService({ dag, scoring, config, reviewService });
  return { dag, service, now };
}

function _addTx(dag, body) {
  const tx = { ...body, prev: body.prev || dag.getRecentPrev() };
  tx.tx_id = computeTxId(tx);
  tx.signature = body.signature || "00";
  dag.addTx(tx);
  return tx;
}

function _content(dag, ctid, extra = {}) {
  dag.saveContent({
    ctid, origin_code: "OH", content_hash: shake256(`c:${ctid}`), author_tip_id: AUTHOR,
    status: CONTENT_STATUS.REGISTERED, registered_at: 1775001600000, tx_id: shake256(`reg:${ctid}`), ...extra,
  });
}

function _dispute(dag, ctid, ts, data = {}) {
  return _addTx(dag, {
    tx_type: TX_TYPES.CONTENT_DISPUTED, timestamp: ts,
    data: { ctid, disputer_tip_id: DISPUTER, author_tip_id: AUTHOR, reason: "origin_mismatch", claimed_origin: "AG", declared_origin: "OH", pre_dispute_status: CONTENT_STATUS.REGISTERED, stake: 50, ...data },
  });
}

function _summon(dag, ctid, tip, { ts, commit, reveal, appeal = false }) {
  return _addTx(dag, {
    tx_type: TX_TYPES.JURY_SUMMONS, timestamp: ts,
    data: { ctid, juror_tip_id: tip, stake: 10, commit_deadline: commit, reveal_deadline: reveal, is_appeal: appeal, node_id: NODE_ID },
  });
}

function _commit(dag, ctid, tip, ts, appeal = false) {
  return _addTx(dag, { tx_type: TX_TYPES.JURY_VOTE_COMMIT, timestamp: ts, data: { ctid, juror_tip_id: tip, commitment: shake256(tip), is_appeal: appeal } });
}

function _reveal(dag, ctid, tip, ts, vote = "MATCH", appeal = false) {
  return _addTx(dag, { tx_type: TX_TYPES.JURY_VOTE_REVEAL, timestamp: ts, data: { ctid, juror_tip_id: tip, vote, salt: "s", is_appeal: appeal } });
}

describe("oversight snapshot: content reviews", () => {
  test("an assigned review shows its reviewer, age and when the network reassigns it", () => {
    const fx = _setup();
    const ctid = "tip://c/OH-00000000000001-0001";
    _content(fx.dag, ctid, { prescan_tier: "high" });
    const triggered = fx.now - 10 * HOUR;
    fx.dag.savePrescanReview({ review_id: "rv_1", ctid, creator_tip_id: AUTHOR, assigned_reviewer: REVIEWER_1, triggered_at_round: 1, triggered_at_ms: triggered, state: PRESCAN_REVIEW_STATES.TRIGGERED });

    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.reviews.assigned).toHaveLength(1);
    const row = snap.reviews.assigned[0];
    expect(row).toMatchObject({ review_id: "rv_1", assigned_reviewer: REVIEWER_1, reviewer_name: "Rita Reviewer", prescan_tier: "high", overdue: false, post_no_shows: 0, next_no_show_auto_confirms: false });
    expect(row.auto_recuse_at_ms).toBe(triggered + REVIEWER.AUTO_RECUSE_AGE_MS);
    expect(row.remaining_ms).toBe(triggered + REVIEWER.AUTO_RECUSE_AGE_MS - fx.now);
    const p = snap.people.find(x => x.tip_id === REVIEWER_1);
    expect(p).toMatchObject({ reviews_open: 1, actions_owed: 1, oldest_since_ms: triggered });
    expect(snap.attention).toEqual([]);
  });

  test("past the SLA plus slack is red; within 6h of it is amber", () => {
    const fx = _setup();
    _content(fx.dag, "tip://c/a", { prescan_tier: "high" });
    _content(fx.dag, "tip://c/b", { prescan_tier: "critical" });
    fx.dag.savePrescanReview({ review_id: "rv_late", ctid: "tip://c/a", creator_tip_id: AUTHOR, assigned_reviewer: REVIEWER_1, triggered_at_round: 1, triggered_at_ms: fx.now - REVIEWER.AUTO_RECUSE_AGE_MS - 20 * 60000, state: PRESCAN_REVIEW_STATES.TRIGGERED });
    fx.dag.savePrescanReview({ review_id: "rv_soon", ctid: "tip://c/b", creator_tip_id: AUTHOR, assigned_reviewer: REVIEWER_1, triggered_at_round: 2, triggered_at_ms: fx.now - REVIEWER.AUTO_RECUSE_AGE_MS + 2 * HOUR, state: PRESCAN_REVIEW_STATES.TRIGGERED });

    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.attention.map(a => [a.severity, a.kind, a.review_id])).toEqual([
      ["red", "review_overdue", "rv_late"],
      ["amber", "review_due_soon", "rv_soon"],
    ]);
    expect(snap.totals).toMatchObject({ reviews_assigned: 2, attention_red: 1, attention_amber: 1 });
  });

  test("two SLA no-shows on a post: the next one auto-confirms instead of re-drawing", () => {
    const fx = _setup();
    const ctid = "tip://c/capped";
    _content(fx.dag, ctid, { prescan_tier: "high" });
    for (const [i, id] of ["rv_x1", "rv_x2"].entries()) {
      fx.dag.savePrescanReview({ review_id: id, ctid, creator_tip_id: AUTHOR, assigned_reviewer: JURORS[i], triggered_at_round: i + 1, triggered_at_ms: fx.now - (100 - i) * HOUR, state: PRESCAN_REVIEW_STATES.RECUSED, decision_note: "sla_expired" });
    }
    fx.dag.savePrescanReview({ review_id: "rv_x3", ctid, creator_tip_id: AUTHOR, assigned_reviewer: REVIEWER_1, triggered_at_round: 9, triggered_at_ms: fx.now - HOUR, state: PRESCAN_REVIEW_STATES.TRIGGERED });

    const row = fx.service.snapshot({ now: fx.now }).reviews.assigned[0];
    expect(row.post_no_shows).toBe(2);
    expect(row.next_no_show_auto_confirms).toBe(true);
    expect(row.previous_reviewers.map(r => r.reviewer_tip_id).sort()).toEqual([JURORS[0], JURORS[1]].sort());
  });

  test("a confirmed review waits on the creator, then escalates", () => {
    const fx = _setup();
    _content(fx.dag, "tip://c/conf", { status: CONTENT_STATUS.PENDING_REVIEW });
    const confirmedAt = fx.now - 3 * HOUR;
    fx.dag.savePrescanReview({ review_id: "rv_c", ctid: "tip://c/conf", creator_tip_id: AUTHOR, assigned_reviewer: REVIEWER_1, triggered_at_round: 1, decided_at_round: 2, confirmed_at_round: 2, confirmed_at_ms: confirmedAt, suggested_origin: "AG", state: PRESCAN_REVIEW_STATES.CONFIRMED });

    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.reviews.awaiting_creator).toEqual([expect.objectContaining({
      review_id: "rv_c", creator_tip_id: AUTHOR, suggested_origin: "AG", auto_confirmed: false,
      escalates_at_ms: confirmedAt + REVIEWER.CREATOR_DECISION_WINDOW_MS, overdue: false,
    })]);
    expect(snap.people.find(p => p.tip_id === REVIEWER_1)).toMatchObject({ reviews_awaiting_creator: 1, reviews_open: 0 });
  });

  test("a review left confirmed after its dispute was filed is not waiting on the creator", () => {
    // Seen on mainnet 2026-12-08: the auto-escalation dispute landed but the
    // review row stayed CONFIRMED, so it read as an overdue escalation twice.
    const fx = _setup();
    const ctid = "tip://c/esc";
    _content(fx.dag, ctid, { status: CONTENT_STATUS.DISPUTED });
    const confirmedAt = fx.now - 12 * 24 * HOUR;
    fx.dag.savePrescanReview({ review_id: "rv_e", ctid, creator_tip_id: AUTHOR, assigned_reviewer: REVIEWER_1, triggered_at_round: 1, decided_at_round: 2, confirmed_at_round: 2, confirmed_at_ms: confirmedAt, suggested_origin: "AG", state: PRESCAN_REVIEW_STATES.CONFIRMED });

    const before = fx.service.snapshot({ now: fx.now });
    expect(before.attention.map(a => a.kind)).toContain("escalation_overdue");

    _dispute(fx.dag, ctid, confirmedAt + REVIEWER.CREATOR_DECISION_WINDOW_MS + 500, { disputer_tip_id: null, auto_escalation: true });
    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.reviews.awaiting_creator).toEqual([]);
    expect(snap.totals.reviews_awaiting_creator).toBe(0);
    expect(snap.attention.map(a => a.kind)).not.toContain("escalation_overdue");
    expect((snap.people.find(p => p.tip_id === REVIEWER_1) || {}).reviews_awaiting_creator || 0).toBe(0);
  });
});

describe("oversight snapshot: juries and expert panels", () => {
  test("a jury in its commit window lists each seat and who still owes a vote", () => {
    const fx = _setup();
    const ctid = "tip://c/jury";
    _content(fx.dag, ctid, { status: CONTENT_STATUS.DISPUTED });
    const filed = fx.now - 5 * HOUR;
    const d = _dispute(fx.dag, ctid, filed);
    for (const j of JURORS) _summon(fx.dag, ctid, j, { ts: filed + 1, commit: fx.now + 20 * HOUR, reveal: fx.now + 32 * HOUR });
    _commit(fx.dag, ctid, JURORS[0], filed + 10);
    _commit(fx.dag, ctid, JURORS[1], filed + 11);

    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.juries).toHaveLength(1);
    const c = snap.juries[0];
    expect(c).toMatchObject({ ctid, stage: "jury", dispute_tx_id: d.tx_id, phase: "commit", seats_target: 7, seats_filled: 7, committed: 2, revealed: 0, votes_needed: 5, can_still_vote: 7, quorum_reachable: true, flags: [] });
    expect(c.members.filter(m => m.owes === "commit")).toHaveLength(5);
    expect(snap.people.find(p => p.tip_id === JURORS[6])).toMatchObject({ jury_seats_open: 1, actions_owed: 1 });
    expect(snap.people.find(p => p.tip_id === JURORS[0])).toMatchObject({ jury_seats_open: 1, actions_owed: 0 });
  });

  test("in the reveal window with fewer than 5 committed, quorum is out of reach (amber)", () => {
    const fx = _setup();
    const ctid = "tip://c/thin";
    _content(fx.dag, ctid, { status: CONTENT_STATUS.DISPUTED });
    const filed = fx.now - 80 * HOUR;
    _dispute(fx.dag, ctid, filed);
    for (const j of JURORS) _summon(fx.dag, ctid, j, { ts: filed + 1, commit: fx.now - HOUR, reveal: fx.now + 6 * HOUR });
    for (const j of JURORS.slice(0, 4)) _commit(fx.dag, ctid, j, filed + 10);

    const snap = fx.service.snapshot({ now: fx.now });
    const c = snap.juries[0];
    expect(c).toMatchObject({ phase: "reveal", can_still_vote: 4, quorum_reachable: false, flags: ["quorum_unreachable"] });
    expect(c.members.filter(m => m.missed === "commit")).toHaveLength(3);
    expect(snap.attention).toEqual([expect.objectContaining({ severity: "amber", kind: "quorum_unreachable", ctid })]);
  });

  test("a dispute with no jury summoned is red, and the 24h auto-escalation is named", () => {
    const fx = _setup();
    _content(fx.dag, "tip://c/nojury", { status: CONTENT_STATUS.DISPUTED });
    _content(fx.dag, "tip://c/auto", { status: CONTENT_STATUS.DISPUTED });
    _dispute(fx.dag, "tip://c/nojury", fx.now - 3 * HOUR);
    _dispute(fx.dag, "tip://c/auto", fx.now - 2 * HOUR, { auto: true, reason: "creator_decision_window_expired", disputer_tip_id: undefined, source_review_id: "rv_9" });

    const snap = fx.service.snapshot({ now: fx.now });
    const kinds = snap.attention.map(a => [a.severity, a.kind, a.ctid]);
    expect(kinds).toEqual(expect.arrayContaining([
      ["red", "no_jury_seated", "tip://c/nojury"],
      ["red", "auto_escalation_without_jury", "tip://c/auto"],
    ]));
    expect(snap.juries.find(j => j.ctid === "tip://c/auto")).toMatchObject({ phase: "unseated", seats_filled: 0, auto_escalation: true });
  });

  test("a reveal deadline well past with no verdict is red", () => {
    const fx = _setup();
    const ctid = "tip://c/late";
    _content(fx.dag, ctid, { status: CONTENT_STATUS.DISPUTED });
    const filed = fx.now - 100 * HOUR;
    _dispute(fx.dag, ctid, filed);
    for (const j of JURORS) _summon(fx.dag, ctid, j, { ts: filed + 1, commit: fx.now - 20 * HOUR, reveal: fx.now - HOUR });
    for (const j of JURORS.slice(0, 5)) { _commit(fx.dag, ctid, j, filed + 10); _reveal(fx.dag, ctid, j, filed + 20); }

    const c = fx.service.snapshot({ now: fx.now }).juries[0];
    expect(c).toMatchObject({ phase: "awaiting_verdict", revealed: 5, quorum_reachable: true });
    expect(c.flags).toContain("verdict_overdue");
  });

  test("a decided jury leaves the open list and its misses count against the jurors", () => {
    const fx = _setup();
    const ctid = "tip://c/done";
    _content(fx.dag, ctid);
    const filed = fx.now - 200 * HOUR;
    _dispute(fx.dag, ctid, filed);
    for (const j of JURORS) _summon(fx.dag, ctid, j, { ts: filed + 1, commit: filed + 72 * HOUR, reveal: filed + 84 * HOUR });
    for (const j of JURORS.slice(0, 6)) _commit(fx.dag, ctid, j, filed + 10);
    for (const j of JURORS.slice(0, 5)) _reveal(fx.dag, ctid, j, filed + 73 * HOUR);
    _addTx(fx.dag, { tx_type: TX_TYPES.ADJUDICATION_RESULT, timestamp: filed + 85 * HOUR, data: { ctid, verdict: VERDICT.DISMISSED } });

    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.juries).toEqual([]);
    expect(snap.totals.resolved_last_30d).toBe(1);
    expect(snap.people.find(p => p.tip_id === JURORS[5])).toMatchObject({ missed_reveals: 1, missed_commits: 0 });
    expect(snap.people.find(p => p.tip_id === JURORS[6])).toMatchObject({ missed_commits: 1 });
  });

  test("an appeal moves the case to the expert panel list", () => {
    const fx = _setup();
    const ctid = "tip://c/appeal";
    _content(fx.dag, ctid, { status: CONTENT_STATUS.DISPUTED });
    const filed = fx.now - 100 * HOUR;
    _dispute(fx.dag, ctid, filed);
    for (const j of JURORS) _summon(fx.dag, ctid, j, { ts: filed + 1, commit: filed + 72 * HOUR, reveal: filed + 84 * HOUR });
    _addTx(fx.dag, { tx_type: TX_TYPES.ADJUDICATION_RESULT, timestamp: filed + 85 * HOUR, data: { ctid, verdict: VERDICT.NO_QUORUM, terminal: false } });
    const ap = _addTx(fx.dag, { tx_type: TX_TYPES.APPEAL_FILED, timestamp: filed + 85 * HOUR + 1, data: { ctid, appellant_tip_id: "SYSTEM_AUTO_ESCALATION", stake: 0 } });
    for (const e of EXPERTS) _summon(fx.dag, ctid, e, { ts: filed + 86 * HOUR, commit: fx.now + 40 * HOUR, reveal: fx.now + 52 * HOUR, appeal: true });

    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.juries).toEqual([]);
    expect(snap.panels).toEqual([expect.objectContaining({ ctid, stage: "expert_panel", appeal_tx_id: ap.tx_id, system_appeal: true, seats_target: 5, seats_filled: 5, votes_needed: 3, phase: "commit" })]);
    expect(snap.people.find(p => p.tip_id === EXPERTS[0])).toMatchObject({ panel_seats_open: 1, actions_owed: 1 });
    // The jury that failed quorum still counts its no-shows.
    expect(snap.people.find(p => p.tip_id === JURORS[0])).toMatchObject({ missed_commits: 1, jury_seats_open: 0 });
  });
});

describe("oversight snapshot: pools and constants", () => {
  test("counts opted-in pools and echoes the protocol's own constants", () => {
    const fx = _setup();
    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.pools).toMatchObject({ jurors_opted_in: 7, jurors_at_min_score: 7, experts_opted_in: 5, experts_at_min_score: 5, reviewers_opted_in: 1, reviewer_can_be_drawn: true, counted: true });
    expect(snap.constants).toMatchObject({ jury_size: 7, jury_quorum: 5, jury_majority: 3, expert_panel_size: 5, expert_min_votes: 3, review_sla_ms: REVIEWER.AUTO_RECUSE_AGE_MS });
    expect(snap.node).toEqual({ node_id: NODE_ID, version: "test" });
  });
});

describe("oversight snapshot: bounded cost on a live node", () => {
  test("route calls share one snapshot for 30s; a caller passing now always gets a fresh one", () => {
    const fx = _setup();
    const spy = jest.spyOn(fx.dag, "getTxsByType");
    const a = fx.service.snapshot();
    const b = fx.service.snapshot();
    expect(b).toBe(a);
    const calls = spy.mock.calls.length;
    fx.service.snapshot({ now: fx.now });
    expect(spy.mock.calls.length).toBeGreaterThan(calls);
  });

  test("reads every identity once per snapshot and never runs the reviewer pool listing", () => {
    const fx = _setup();
    const all = jest.spyOn(fx.dag, "getAllIdentities");
    fx.service.snapshot({ now: fx.now });
    expect(all).toHaveBeenCalledTimes(1);
  });

  test("nobody can be drawn as a reviewer while posts wait: red", () => {
    const fx = _setup();
    fx.dag.saveIdentity({ ...fx.dag.getIdentity(REVIEWER_1), reviewer_consent: false });
    _content(fx.dag, "tip://c/waits", { prescan_tier: "high", prescan_status: "completed", prescan_completed_at: fx.now - 49 * HOUR });
    const snap = fx.service.snapshot({ now: fx.now });
    expect(snap.reviews.waiting.map(w => w.ctid)).toContain("tip://c/waits");
    expect(snap.pools).toMatchObject({ reviewers_opted_in: 0, reviewer_can_be_drawn: false });
    expect(snap.attention).toEqual(expect.arrayContaining([expect.objectContaining({ severity: "red", kind: "reviewer_pool_empty", count: 1 })]));
  });

  test("the quick reviewer check agrees with the protocol's own draw", () => {
    const { selectReviewer } = require(path.join(SRC, "reviewer-selection"));
    const fx = _setup();
    const draws = () => selectReviewer(fx.dag, initScoring(fx.dag, {}), { reviewId: "x", ctid: "x", round: 0, authorTipId: null }).pass > 0;
    const quick = () => fx.service.snapshot({ now: fx.now }).pools.reviewer_can_be_drawn;
    expect([quick(), draws()]).toEqual([true, true]);
    fx.dag.setScore(REVIEWER_1, 400, 0, fx.now);              // below every pass
    expect([quick(), draws()]).toEqual([false, false]);
    fx.dag.setScore(REVIEWER_1, 550, 0, fx.now);              // only the fallback pass
    expect([quick(), draws()]).toEqual([true, true]);
    fx.dag.saveIdentity({ ...fx.dag.getIdentity(REVIEWER_1), reviewer_consent: false });
    expect([quick(), draws()]).toEqual([false, false]);
  });

  test("past the identity ceiling pool counts are skipped, not computed", () => {
    const fx = _setup();
    const { _internal } = require(path.join(SRC, "services", "oversight-service"));
    jest.spyOn(fx.dag, "identityCount").mockReturnValue(_internal.POOL_MAX_IDENTITIES + 1);
    const all = jest.spyOn(fx.dag, "getAllIdentities");
    const snap = fx.service.snapshot({ now: fx.now });
    expect(all).not.toHaveBeenCalled();
    expect(snap.pools).toMatchObject({ counted: false, identity_count: _internal.POOL_MAX_IDENTITIES + 1, jurors_opted_in: null });
  });
});
