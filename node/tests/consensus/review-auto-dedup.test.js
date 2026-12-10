/**
 * @file tests/consensus/review-auto-dedup.test.js
 * @description One review escalation per post. When a flagged post reaches the
 * no-show cap, every node's trigger proposes its own auto-confirm (each with a
 * review_id derived from its own proposal round), and 24 hours later every
 * node proposes its own auto dispute. From REVIEW_AUTO_DEDUP_ACTIVATION_MS,
 * commit keeps one auto-confirm per post per batch, refuses a second review
 * escalation for the post, and the escalation closes the slot it names.
 * Before activation the behaviour is unchanged. Runs on memory and SQLite.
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
const { nowMs } = require(path.join(SHARED, "time"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { createPrescanReviewTrigger } = require(path.join(SRC, "consensus", "prescan-review-trigger"));

const {
  TX_TYPES, PRESCAN_REVIEW_STATES, CONTENT_STATUS, RECUSAL_REASONS, PRESCAN_REVIEW_CAP,
} = require(path.join(SHARED, "constants"));
const { seedAnchorTx } = require(path.join(__dirname, "..", "helpers", "seed-anchor-tx"));
const { CONTENT_GRACE, REVIEWER } = require(path.join(SHARED, "protocol-constants"));

beforeAll(async () => { await initCrypto(); });

const NODE_ID = "tip://node/n1";
const VP_ID = "tip://vp/v1";
const CREATOR = "tip://id/US-cccccccccccccccc";
const REVIEWER_1 = "tip://id/US-1111aaaa1111aaaa";
const CTID = "tip://c/OH-11111111111111-0001";
const ACTIVATION = 1_800_000_000_000;
// The duplicate guards switch on later than the no-show cap, so the same
// fixture can show behaviour before and after.
const DEDUP = ACTIVATION + 10 * 24 * 3600 * 1000;
const LATE = DEDUP + 365 * 24 * 3600 * 1000;
const T0 = ACTIVATION - 30 * 24 * 3600 * 1000;   // content registered well before activation
// Keys must already be valid at the emitted tx's wall-clock timestamp.
const REG = 1767225600000;                       // 2026-01-01

const tmpDirs = [];
afterAll(() => { for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true }); });

function _setup({ sqlite = false, activationMs = ACTIVATION, dedupMs = DEDUP } = {}) {
  let dbPath = ":memory:";
  if (sqlite) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-review-dedup-"));
    tmpDirs.push(dir);
    dbPath = path.join(dir, "dag.db");
  }
  const dag = initDAG({ dbPath });
  const nodeKp = generateMLDSAKeypair();
  const reviewerKp = generateMLDSAKeypair();

  dag.saveNode({ node_id: NODE_ID, name: "n1", public_key: nodeKp.publicKey, status: "active", registered_at: REG });
  dag.saveVP({ vp_id: VP_ID, name: "VP", jurisdiction: "US", jurisdiction_tier: "green", public_key: "00", status: "active", registered_at: REG });
  dag.saveIdentity({
    tip_id: CREATOR, region: "US", public_key: "00", root_public_key: "00",
    vp_id: VP_ID, verification_tier: "T1", founding: false, status: "active", reviewer_consent: false,
    registered_at: REG, tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: CREATOR }),
  });
  dag.saveIdentity({
    tip_id: REVIEWER_1, region: "US", public_key: reviewerKp.publicKey, root_public_key: reviewerKp.publicKey,
    vp_id: VP_ID, verification_tier: "T1", founding: false, status: "active", reviewer_consent: true,
    registered_at: REG, tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: REVIEWER_1 }),
  });

  const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey, prescanReviewCapActivationMs: activationMs, reviewAutoDedupActivationMs: dedupMs };
  const scoring = initScoring(dag, config);
  dag.setScore(REVIEWER_1, 900, 0, REG);

  const submitted = [];
  const submitTx = (tx) => { submitted.push(tx); };
  const prescanReviewTrigger = createPrescanReviewTrigger({ dag, scoring, config, submitTx });
  const commitHandler = createCommitHandler({ dag, scoring, config, prescanReviewTrigger, nodeId: NODE_ID });

  let round = 100;
  function commit(txs, certTimestamp) {
    round++;
    return commitHandler.commitOrderedTxs(txs, round, { certTimestamp });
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

  // n SLA recusals already on the post, as the mainnet loop leaves them.
  // Each under a different (long gone) reviewer so REVIEWER_1 stays eligible.
  function seedNoShows(n) {
    for (let i = 0; i < n; i++) {
      dag.savePrescanReview({
        review_id: `pr_noshow_${i}`, ctid: CTID, creator_tip_id: CREATOR, assigned_reviewer: `tip://id/US-${String(i).padStart(16, "0")}`,
        triggered_at_round: 10 + i, triggered_at_ms: T0 + i * 1000, decided_at_round: 11 + i,
        state: PRESCAN_REVIEW_STATES.RECUSED, decision_note: RECUSAL_REASONS.SLA_EXPIRED,
      });
    }
  }

  return { dag, commit, submitted, prescanReviewTrigger, seedNoShows, config, currentRound: () => round };
}


// The trigger stamps each proposal with the wall clock; wait a tick so two
// proposals made back to back are distinct transactions, as on two nodes.
function _tick() { const t = nowMs(); while (nowMs() === t) { /* spin */ } }

// Auto-confirm proposals for the same post from n different proposal rounds,
// as n nodes each leading a different round would make them.
function _autoConfirms(fx, n, firstRound = 200) {
  for (let i = 0; i < n; i++) { _tick(); fx.prescanReviewTrigger.checkPending(ACTIVATION, firstRound + i); }
  const txs = fx.submitted.filter(t => t.tx_type === TX_TYPES.PRESCAN_REVIEW_CONFIRMED);
  fx.submitted.length = 0;
  expect(new Set(txs.map(t => t.data.review_id)).size).toBe(n);
  return txs;
}

// Auto disputes proposed for the post once the creator window has closed.
function _autoDisputes(fx, at, n, firstRound = 400) {
  for (let i = 0; i < n; i++) { _tick(); fx.prescanReviewTrigger.checkPending(at, firstRound + i); }
  const txs = fx.submitted.filter(t => t.tx_type === TX_TYPES.CONTENT_DISPUTED);
  fx.submitted.length = 0;
  return txs;
}

const _slots = fx => fx.dag.getPrescanReviewsByCtid(CTID).filter(r => r.decision_note === PRESCAN_REVIEW_CAP.AUTO_DECISION_NOTE);
const _disputes = fx => fx.dag.getTxsByTypeAndCtid(TX_TYPES.CONTENT_DISPUTED, CTID);

describe.each([["memory", false], ["sqlite", true]])("one review escalation per post (%s store)", (_label, sqlite) => {

  test.each([2, 3])("%i nodes propose the auto-confirm in one commit: one slot", (n) => {
    const fx = _setup({ sqlite });
    fx.seedNoShows(PRESCAN_REVIEW_CAP.MAX_NO_SHOWS);
    const txs = _autoConfirms(fx, n);
    fx.commit(txs, DEDUP + 60_000);
    const slots = _slots(fx);
    expect(slots).toHaveLength(1);
    expect(slots[0].review_id).toBe(txs[0].data.review_id);
    expect(slots[0].state).toBe(PRESCAN_REVIEW_STATES.CONFIRMED);
  });

  test("before activation the copies all commit, as before", () => {
    const fx = _setup({ sqlite, dedupMs: LATE });
    fx.seedNoShows(PRESCAN_REVIEW_CAP.MAX_NO_SHOWS);
    fx.commit(_autoConfirms(fx, 3), DEDUP + 60_000);
    expect(_slots(fx)).toHaveLength(3);
  });

  test("two auto disputes in one commit: one dispute", () => {
    const fx = _setup({ sqlite });
    fx.seedNoShows(PRESCAN_REVIEW_CAP.MAX_NO_SHOWS);
    const t1 = DEDUP + 60_000;
    fx.commit(_autoConfirms(fx, 1), t1);
    const disputes = _autoDisputes(fx, t1 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 1000, 2);
    expect(disputes).toHaveLength(2);
    expect(disputes[0].tx_id).not.toBe(disputes[1].tx_id);
    fx.commit(disputes, t1 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 5000);
    expect(_disputes(fx)).toHaveLength(1);
    expect(fx.dag.getContent(CTID).status).toBe(CONTENT_STATUS.DISPUTED);
  });

  test("two auto disputes in consecutive commits: one dispute", () => {
    const fx = _setup({ sqlite });
    fx.seedNoShows(PRESCAN_REVIEW_CAP.MAX_NO_SHOWS);
    const t1 = DEDUP + 60_000;
    fx.commit(_autoConfirms(fx, 1), t1);
    const disputes = _autoDisputes(fx, t1 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 1000, 2);
    expect(disputes).toHaveLength(2);
    fx.commit([disputes[0]], t1 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 5000);
    fx.commit([disputes[1]], t1 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 10_000);
    const committed = _disputes(fx);
    expect(committed).toHaveLength(1);
    expect(committed[0].tx_id).toBe(disputes[0].tx_id);
  });

  test("before activation a second auto dispute in a later commit is still accepted, as before", () => {
    const fx = _setup({ sqlite, dedupMs: LATE });
    fx.seedNoShows(PRESCAN_REVIEW_CAP.MAX_NO_SHOWS);
    const t1 = DEDUP + 60_000;
    fx.commit(_autoConfirms(fx, 1), t1);
    const disputes = _autoDisputes(fx, t1 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 1000, 2);
    fx.commit([disputes[0]], t1 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 5000);
    fx.commit([disputes[1]], t1 + REVIEWER.CREATOR_DECISION_WINDOW_MS + 10_000);
    expect(_disputes(fx)).toHaveLength(2);
  });

  // Two confirmed slots left by duplicates committed before activation, as on mainnet.
  function _twoSlots(dedupMs) {
    const fx = _setup({ sqlite, dedupMs });
    fx.seedNoShows(PRESCAN_REVIEW_CAP.MAX_NO_SHOWS);
    fx.commit(_autoConfirms(fx, 2), ACTIVATION + 60_000);
    expect(_slots(fx).map(r => r.state)).toEqual([PRESCAN_REVIEW_STATES.CONFIRMED, PRESCAN_REVIEW_STATES.CONFIRMED]);
    return fx;
  }

  test("the escalation marks the slot named in source_review_id", () => {
    const fx = _twoSlots(DEDUP);
    const at = DEDUP + 60_000;
    const disputes = _autoDisputes(fx, at, 1);
    const open = fx.dag.getOpenPrescanReviewByCtid(CTID).review_id;
    const named = disputes.find(t => t.data.source_review_id !== open) || disputes[0];
    fx.commit([named], at + 1000);
    expect(fx.dag.getPrescanReview(named.data.source_review_id).state).toBe(PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE);
  });

  test("an escalation naming the other slot closes that slot, not the one the lookup finds first", () => {
    const fx = _twoSlots(DEDUP);
    const at = DEDUP + 60_000;
    const [d] = _autoDisputes(fx, at, 1);
    const open = fx.dag.getOpenPrescanReviewByCtid(CTID).review_id;
    const other = _slots(fx).map(r => r.review_id).find(id => id !== open);
    const named = { ...d, data: { ...d.data, source_review_id: other } };
    // Re-sign the edited copy with the node key, as another node would have signed its own.
    const { computeTxId, signTransaction } = require(path.join(SHARED, "crypto"));
    const body = { tx_type: named.tx_type, timestamp: named.timestamp, data: named.data };
    body.tx_id = computeTxId(body);
    const signed = signTransaction(body, fx.config.nodePrivateKey);
    fx.commit([signed], at + 1000);
    expect(_disputes(fx)).toHaveLength(1);
    expect(fx.dag.getPrescanReview(other).state).toBe(PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE);
    expect(fx.dag.getPrescanReview(open).state).toBe(PRESCAN_REVIEW_STATES.CONFIRMED);
  });

  test("before activation the escalation marks the slot the open-review lookup returns, as before", () => {
    const fx = _twoSlots(LATE);
    const at = DEDUP + 60_000;
    const [d] = _autoDisputes(fx, at, 1);
    const open = fx.dag.getOpenPrescanReviewByCtid(CTID).review_id;
    fx.commit([d], at + 1000);
    expect(fx.dag.getPrescanReview(open).state).toBe(PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE);
  });
});
