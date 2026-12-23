/**
 * @file @tip-protocol/node/src/consensus/commit-handler.js
 * @description Processes ordered transactions from Bullshark and commits to DAG.
 *
 * When Bullshark commits an anchor, it outputs a deterministically ordered
 * list of transactions. This handler:
 *   1. Validates each tx against current DAG state (may have changed since API time)
 *   2. Writes valid txs to DAG
 *   3. Updates derived state (identities, content, scores, revocations, etc.)
 *   4. Drops invalid txs with a log (e.g. content already registered by another node)
 *
 * This replaces the old replayDerivedState() from gossip.js with full validation
 * and support for all tx types including dispute, jury, and appeal.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");

const { TX_TYPES, CONTENT_STATUS, VERDICT, TX_REJECTION_REASON, DOMAIN_HEALTHY_EXPIRY_MS, DOMAIN_QUORUM, PRESCAN_REVIEW_STATES, REGISTER_CREDIT, ORG_MEMBER_STATUS, KEY_RETIREMENT_GRACE_MS, KEY_RETIREMENT_ACTIVATION_MS, SCORE_CAUSE_CHECK_ACTIVATION_MS, PRESCAN_REVIEW_CAP, ORG_ID_BASIS } = require("../../../shared/constants");
const { regCreditSums, regCreditRemaining } = require("../reg-credit");
const { inAnchorDedupActive } = require("./sealed-requeue-gate");
const { createScoreCauseCheck } = require("./score-cause-check");
const { validateTransaction } = require("../validators/tx-validator");
const rules = require("../validators/business-rules");
const { noteTakeovers } = require("../services/url-takeovers");
const { noteRegistration } = require("../services/registered-again");
const contentRegisterSchema = require("../schemas/content-register");
const registerIdentitySchema = require("../schemas/register-identity");
const bindDomainSchema = require("../schemas/bind-domain");
const { domainQuorumOn } = require("../validators/website-gate");
const siteSnapshotSchema = require("../schemas/site-snapshot");
const nodeEndpointUpdateSchema = require("../schemas/node-endpoint-update");
const updateProfileSchema = require("../schemas/update-profile");
const prescanReviewTriggeredSchema = require("../schemas/prescan-review-triggered");
const prescanReviewDismissedSchema = require("../schemas/prescan-review-dismissed");
const prescanReviewConfirmedSchema = require("../schemas/prescan-review-confirmed");
const prescanReviewRecusedSchema = require("../schemas/prescan-review-recused");
const prescanReviewClaimedSchema = require("../schemas/prescan-review-claimed");
const prescanReviewClosedSchema = require("../schemas/prescan-review-closed");
const { _deriveClaimReviewId } = require("./prescan-review-trigger");
const prescanCompletedSchema = require("../schemas/prescan-completed");
const registerDomainSchema = require("../schemas/register-domain");
const prescanReviewAcceptCorrectionSchema = require("../schemas/prescan-review-accept-correction");
const prescanReviewDisputeSchema = require("../schemas/prescan-review-dispute");
const keyRotatedSchema = require("../schemas/key-rotated");
const keyRecoverySchema = require("../schemas/key-recovery");
const interestRegisteredSchema = require("../schemas/interest-registered");
const linkPlatformSchema = require("../schemas/link-platform");
const unlinkPlatformSchema = require("../schemas/unlink-platform");
const orgMemberInvitedSchema = require("../schemas/org-member-invited");
const orgMemberInviteCancelledSchema = require("../schemas/org-member-invite-cancelled");
const orgMemberAddedSchema = require("../schemas/org-member-added");
const orgMemberRemovedSchema = require("../schemas/org-member-removed");
const orgMemberRolesChangedSchema = require("../schemas/org-member-roles-changed");
const orgRegistryAttachedSchema = require("../schemas/org-registry-attached");
const orgRoster = require("../schemas/_org-members");
const { verifyTxSignature: unifiedVerifyTxSignature, verifyCosignatures, checkSignerKeysCurrent } = require("../schemas/_common");
const { TX_SIGNATURE_REGISTRY } = require("../schemas/_registry");

// GH #51 — tx_type to schema-module map for the unified signature
// dispatcher. tx types without a schema fall through to the registry
// (schemas/_registry.js) via verifyTxSignature's resolveSignatureContract.
const { SCHEMA_FOR_TX_TYPE } = require("../schemas/_schema-map");
// Sister schemas exist but their tx_type lives elsewhere or they share
// dispatch with another schema's TX_TYPE — keep imports so they're not
// orphaned by the linter, and so future tx_types that promote out of
// the registry can wire in here cleanly.
void registerDomainSchema; void prescanReviewAcceptCorrectionSchema; void prescanReviewDisputeSchema;
const { applyScoreEffect, scoreTargetTipId, initialState } = require("../score-effects");
const { verifyBodySignature, mldsaVerify, canonicalTx, canonicalJson, shake256, computeTxId, signTransaction } = require("../../../shared/crypto");
const { createRejectionSink } = require("./tx-rejection-sink");
const { getLogger } = require("../logger");

const log = getLogger("tip.commit");

// Post-resolution content status for "author wins" verdicts (Stage-2
// DISMISSED / CONSERVATIVE_LABEL and Stage-3 overturn UPHELD→DISMISSED).
// If the dispute was filed while a prescan review was open, pre_dispute_status
// captured PENDING_REVIEW — but that review row is now terminal
// (ESCALATED_TO_DISPUTE) and no reviewer is waiting. The dispute answered
// the review's question conclusively in the author's favor, so the content
// is positively cleared → VERIFIED. For any other prior state we replay
// the pre-dispute status verbatim.
function _postResolutionStatus(preDisputeStatus) {
  if (preDisputeStatus === CONTENT_STATUS.PENDING_REVIEW) {
    return CONTENT_STATUS.VERIFIED;
  }
  return preDisputeStatus || CONTENT_STATUS.REGISTERED;
}

/**
 * Map a business-rule failure message to the most specific reason code.
 *
 * Coarse mapping by intent — the full message lives in `reason_detail`,
 * so callers/dashboards always have the precise text. Reason codes here
 * exist to give programmatic discriminability for the common cases users
 * are most likely to ask about.
 *
 * Lives in commit-handler (not the sink) because the input format —
 * stringified error messages from `validators/business-rules.js` — is
 * specific to this caller. A future drop site outside commit-handler
 * would have different inputs and need a different mapper.
 *
 * Add a new specific code only when (a) the failure is common AND
 * (b) the remediation differs meaningfully from the generic case.
 */
// How long a score change may wait for its cause to reach the chain.
const SCORE_CAUSE_WAIT_MS = 60 * 60 * 1000;

function _mapBusinessRuleReason(error) {
  if (!error) return TX_REJECTION_REASON.REVALIDATION_FAILED;
  if (error.includes("Identity already registered")) return TX_REJECTION_REASON.IDENTITY_ALREADY_REGISTERED;
  if (error.includes("Content already registered")) return TX_REJECTION_REASON.CONTENT_ALREADY_REGISTERED;
  if (error.includes("already bound to a different TIP-ID")) return TX_REJECTION_REASON.DOMAIN_ALREADY_CLAIMED;
  if (error.includes("reg_credit rate cap reached")) return TX_REJECTION_REASON.REG_CREDIT_CAP_REACHED;
  if (error.startsWith(siteSnapshotSchema.STALE)) return TX_REJECTION_REASON.SITE_SNAPSHOT_STALE;
  if (error.startsWith(siteSnapshotSchema.WITNESS_INVALID)) return TX_REJECTION_REASON.SITE_SNAPSHOT_WITNESS_INVALID;
  return TX_REJECTION_REASON.REVALIDATION_FAILED;
}

/**
 * Create a commit handler.
 *
 * Note: as of Commit 2 (#13/#15), commit-handler no longer needs the
 * `scoring` engine or the node `config` — score effects are applied via
 * the `SCORE_UPDATE` handler reading `tx.data.delta` directly, the
 * CONTENT_RETRACTED penalty inlines the cache mutation, and there's no
 * tx-signing or node-identity work left here. Existing callers can still
 * pass `{ dag, scoring, config }` — the extra props are harmlessly
 * ignored by destructure.
 *
 * Commit 3 adds optional `verdictTrigger` and `cleanRecordTrigger`
 * dependencies. They own their own state (heap / day-counter) and are
 * delegated to in two places:
 *   - per applied tx in `_applyDerivedState` (verdict-trigger only —
 *     cleans up its heap on verdict-relevant tx types)
 *   - once at the end of `commitOrderedTxs` (both triggers)
 * When omitted (unit tests, replay-only paths) the delegation is silently
 * skipped — useful for exercising commit semantics without wiring the
 * full consensus stack.
 *
 * @param {Object} options
 * @param {Object} options.dag                   DAG store
 * @param {Object} [options.verdictTrigger]      Post-round verdict scheduler (Commit 3)
 * @param {Object} [options.cleanRecordTrigger]  Post-round clean-record bonus scheduler
 * @returns {Object} Commit handler
 */

// GH #112: module-level constants shared between _dedupCheck cases and the
// Family B pre-switch freeze block. Defined here so they're allocated once,
// not per-tx-call.
const REVOKE_TYPES = Object.freeze([
  TX_TYPES.REVOKE_VOLUNTARY, TX_TYPES.REVOKE_VP,
  TX_TYPES.REVOKE_DECEASED, TX_TYPES.REVOKE_DEVICE,
]);
const CONTENT_STATUS_MUTATORS = Object.freeze([
  TX_TYPES.CONTENT_DISPUTED, TX_TYPES.CONTENT_VERIFIED,
  TX_TYPES.CONTENT_RETRACTED, TX_TYPES.UPDATE_ORIGIN,
  TX_TYPES.PRESCAN_REVIEW_TRIGGERED,
  // Only its ctid form (a desk pickup) carries data.ctid and flips the status.
  TX_TYPES.PRESCAN_REVIEW_CLAIMED,
  TX_TYPES.PRESCAN_REVIEW_CLOSED,
]);

function _claimsDedupHash(tx, hash) {
  return (tx.tx_type === TX_TYPES.REGISTER_IDENTITY || tx.tx_type === TX_TYPES.ORG_REGISTRY_ATTACHED)
    && tx.data?.dedup_hash === hash;
}

/**
 * Extract the acting identity's tip_id from a tx — the tip_id that
 * `isRevoked` is checked against in that tx's business-rule or schema guard.
 * Returns null for types with no identity actor (REVOKE_*, system txs, etc.).
 * Used by the Family B revocation-freeze check in _dedupCheck.
 */
function _actorTipId(tx) {
  const d = tx.data || {};
  switch (tx.tx_type) {
    // Direct tip_id: actor IS the identity performing the action.
    case TX_TYPES.BIND_DOMAIN:
    case TX_TYPES.KEY_ROTATED:
    case TX_TYPES.KEY_RECOVERY:
    case TX_TYPES.LINK_PLATFORM:
    case TX_TYPES.UNLINK_PLATFORM:
    case TX_TYPES.UPDATE_PROFILE:
    case TX_TYPES.ORG_REGISTRY_ATTACHED:
      return d.tip_id ?? null;
    // Org roster: the signing party.
    case TX_TYPES.ORG_MEMBER_INVITED:
    case TX_TYPES.ORG_MEMBER_ROLES_CHANGED:
      return d.org_tip_id ?? null;
    case TX_TYPES.ORG_MEMBER_ADDED:
      return d.member_tip_id ?? null;
    case TX_TYPES.ORG_MEMBER_INVITE_CANCELLED:
    case TX_TYPES.ORG_MEMBER_REMOVED:
    case TX_TYPES.SITE_SNAPSHOT:
      return d.signer_tip_id ?? null;
    // Content actions — actor field name varies by role.
    case TX_TYPES.REGISTER_CONTENT:
      return d.signer_tip_id ?? null;
    case TX_TYPES.CONTENT_VERIFIED:
      return d.verifier_tip_id ?? null;
    case TX_TYPES.CONTENT_RETRACTED:
    case TX_TYPES.UPDATE_ORIGIN:
    case TX_TYPES.UPDATE_REGISTERED_URLS:
      return d.author_tip_id ?? null;
    case TX_TYPES.CONTENT_DISPUTED:
      return d.disputer_tip_id ?? null;
    // Jury / appeal.
    case TX_TYPES.JURY_VOTE_COMMIT:
    case TX_TYPES.JURY_VOTE_REVEAL:
      return d.juror_tip_id ?? null;
    case TX_TYPES.APPEAL_FILED:
      return d.appellant_tip_id ?? null;
    // PRESCAN_REVIEW_* terminal types: reviewer_tip_id is a required field in
    // tx.data for all three types — no DAG lookup needed.
    case TX_TYPES.PRESCAN_REVIEW_DISMISSED:
    case TX_TYPES.PRESCAN_REVIEW_CONFIRMED:
    case TX_TYPES.PRESCAN_REVIEW_RECUSED:
    case TX_TYPES.PRESCAN_REVIEW_CLAIMED:
      return d.reviewer_tip_id ?? null;
    default:
      return null;
  }
}

function createCommitHandler({ dag, scoring, mempool, verdictTrigger, cleanRecordTrigger, prescanReviewTrigger, prescanCompletionTrigger, siteIngest, coAttest, config, nodeId, isLocallyVerified }) {
  // tx_rejections sink (#64) — every drop site below records to the
  // shared sink so commit-handler rejections share the same row shape
  // as mempool rejections. nodeId precedence: explicit option →
  // config.nodeRegisteredId → config.nodeId → "unknown" sentinel.
  const droppingNodeId = nodeId
    || (config && (config.nodeRegisteredId || config.nodeId))
    || "unknown";
  const _rawPersistRejection = createRejectionSink({ dag, nodeId: droppingNodeId });

  // O(1) counter for /metrics (was a per-scrape 10k-row scan); benign re-broadcast
  // duplicates excluded to match the metric's intent.
  const _metrics = {
    committee_rotation_failures: 0, in_anchor_duplicates_skipped: 0,
    score_cause_mismatches: 0, score_cause_rejected: 0, score_cause_check_errors: 0, score_cause_waiting: 0,
  };
  const _scoreCause = createScoreCauseCheck({ dag });
  let _scoreCauseLogged = 0;

  // Dead ids must be tombstoned or gossip resurrects them into endless
  // drain->stale->drop churn. Local mirror covers the no-mempool path;
  // clearing when large is safe (a dead-prev tx rebuilds after its wait cap).
  const _deadIds = new Set();
  function _tombstone(txId) {
    if (_deadIds.size > 20_000) _deadIds.clear();
    _deadIds.add(txId);
    if (mempool && typeof mempool.tombstone === "function") mempool.tombstone(txId);
  }

  const _benignRotation = /already (exists|in this batch)|non-monotonic/i;
  const _persistRejection = (tx, reason, detail, opts) => {
    if (reason === TX_REJECTION_REASON.REVALIDATION_FAILED
      && tx?.tx_type === TX_TYPES.COMMITTEE_ROTATION
      && !_benignRotation.test(String(detail || ""))) {
      _metrics.committee_rotation_failures++;
    }
    return _rawPersistRejection(tx, reason, detail, opts);
  };


  /**
   * Process an ordered batch of txs from Bullshark.
   * Each tx is validated against current state, written to DAG, and derived state updated.
   *
   * @param {Array<Object>} orderedTxs   Deterministically ordered txs from Bullshark
   * @param {number} round               The round number that committed these txs
   * @param {Object} [opts]
   * @param {number}  [opts.certTimestamp] BFT-Time canonical wall-clock for this round
   *                                     (median of anchor cert's acks.signed_at, integer epoch
   *                                     ms). Deterministic across nodes. Currently flowed
   *                                     through unused — Commit 3 will use it as the trigger
   *                                     clock for post-round verdict logic and clean-record
   *                                     bonus eligibility, replacing scheduler-driven nowMs().
   * @returns {{ committed: number, dropped: number }}
   */
  function commitOrderedTxs(orderedTxs, round, opts = {}) {
    const { certTimestamp = 0 } = opts;
    const voidRotations = new Set(opts.voidRotations || []);
    // Phase 1: Validate all txs BEFORE writing anything.
    //
    // `validated` is also passed to the business-rule guard so first-wins
    // dedup catches duplicates inside this same round (e.g. two competing
    // schedulers' ADJUDICATION_RESULTs for the same ctid both ordered into
    // the same anchor commit — only the first one in the canonical order
    // is admitted).
    const validated = [];
    let dropped = 0;
    // In-batch duplicate copies held for a post-txn verdict (see below).
    const dupHeld = [];
    // A node may requeue a tx from its own certificate that no anchor reached
    // (narwhal, from the activation), so one tx_id can ride two certificates of
    // the same anchor. From the activation, judged on this anchor's BFT time so
    // every node flips together, only the first copy in canonical order is
    // processed; a later copy is the same signed bytes, so skipping it loses
    // nothing. Without this a second copy would run _applyDerivedState again
    // (saveTx ignores the row, the derived effects do not). Copies that exist
    // today (dupHeld requeue on every node) are already refused by the key-based
    // dedup below, so for them only node-local rejection rows change.
    const seenInAnchor = inAnchorDedupActive(certTimestamp) ? new Set() : null;

    // Score-change cause lookups for this batch: accepted siblings, and the
    // first position of every tx so a cause ordered later can be resolved
    // once phase 1 is done.
    const validatedIds = new Set();
    let orderIndex = null;
    const scoreCtx = {
      certTimestamp,
      memo: {},
      position: -1,
      findCause: (id) => {
        const committed = dag.getTx(id);
        if (committed) return { tx: committed, state: "committed" };
        if (validatedIds.has(id)) return { tx: validated.find(t => t.tx_id === id), state: "accepted" };
        if (!orderIndex) {
          orderIndex = new Map();
          orderedTxs.forEach((t, i) => { if (t && t.tx_id && !orderIndex.has(t.tx_id)) orderIndex.set(t.tx_id, i); });
        }
        const at = orderIndex.get(id);
        if (at !== undefined && at > scoreCtx.position) return { tx: orderedTxs[at], state: "later" };
        // Earlier in this batch but not accepted: refused, unless it was held
        // as an in-batch duplicate that may still commit later.
        if (at !== undefined && !dupHeld.some(h => h.tx.tx_id === id)) return { tx: orderedTxs[at], state: "refused" };
        return null;
      },
    };
    const scorePending = [];
    const scoreWaiting = [];
    const scoreEnforce = _scoreCauseActive(certTimestamp);

    for (let _i = 0; _i < orderedTxs.length; _i++) {
      const tx = orderedTxs[_i];
      if (!tx || !tx.tx_id || !tx.tx_type) {
        dropped++;
        continue;
      }

      if (seenInAnchor) {
        if (seenInAnchor.has(tx.tx_id)) {
          _metrics.in_anchor_duplicates_skipped++;
          continue;
        }
        seenInAnchor.add(tx.tx_id);
      }

      // Skip if already in DAG
      if (dag.getTx(tx.tx_id)) continue;

      // The commit rule decided this anchor past the record's effective round on the committee in force.
      if (tx.tx_type === TX_TYPES.COMMITTEE_ROTATION && voidRotations.has(tx.tx_id)) {
        const detail = `committee rotation ${tx.data?.rotation_number} not decided before its effective round ${tx.data?.effective_round}`;
        log.warn(`Round ${round}: rejected tx ${tx.tx_id.slice(0, 16)} (${tx.tx_type}): ${detail}`);
        _persistRejection(tx, TX_REJECTION_REASON.REVALIDATION_FAILED, detail, { round });
        _tombstone(tx.tx_id);
        dropped++;
        continue;
      }

      // Validate structure (schema/field checks). Ordering is the cert DAG's;
      // there is no prev chain to satisfy.
      const validation = validateTransaction(tx, dag, { skipState: true });
      if (!validation.valid) {
        const detail = validation.errors.join("; ");
        log.warn(`Round ${round}: rejected tx ${tx.tx_id.slice(0, 16)} (${tx.tx_type}) , ${detail}`);
        _persistRejection(tx, TX_REJECTION_REASON.REVALIDATION_FAILED, detail, { round });
        _tombstone(tx.tx_id);
        dropped++;
        continue;
      }

      // Consume-once skip: this node already verified these exact bytes at
      // its API (tx_id is content-addressed); gossip/trigger txs never match.
      const _preVerified = typeof isLocallyVerified === "function" && isLocallyVerified(tx.tx_id);
      if (!_preVerified && !_verifyTxSignature(tx)) {
        log.warn(`Round ${round}: rejected tx ${tx.tx_id.slice(0, 16)} (${tx.tx_type}) — signature failed`);
        _persistRejection(tx, TX_REJECTION_REASON.REVALIDATION_FAILED, "signature failed", { round });
        _tombstone(tx.tx_id);
        dropped++;
        continue;
      }

      // The key resolved at tx.timestamp may be retired by the time the round
      // certifies (rotation in flight, or a backdated tx signed with a stolen
      // old key). Judged against the cert time on every node, including the
      // one that pre-verified the bytes at its API.
      if (_keyRetirementActive(certTimestamp)) {
        let current;
        try {
          current = checkSignerKeysCurrent(tx, SCHEMA_FOR_TX_TYPE[tx.tx_type] ?? null, _cosignatureContracts(tx), dag, certTimestamp, KEY_RETIREMENT_GRACE_MS);
        } catch (err) {
          current = { ok: false, error: `signer key check failed: ${err.message}` };
        }
        if (!current.ok) {
          log.warn(`Round ${round}: rejected tx ${tx.tx_id.slice(0, 16)} (${tx.tx_type}): ${current.error}`);
          _persistRejection(tx, TX_REJECTION_REASON.SIGNER_KEY_RETIRED, current.error, { round });
          _tombstone(tx.tx_id);
          dropped++;
          continue;
        }
      }

      // Runs before the dedup below so a score change with no valid cause
      // never takes the place of the one that has it.
      if (tx.tx_type === TX_TYPES.SCORE_UPDATE) {
        scoreCtx.position = _i;
        const sc = _checkScoreCause(tx, scoreCtx, round, scoreEnforce, validated);
        if (sc.wait) {
          scoreWaiting.push(tx);
          continue;
        }
        if (sc.reject) {
          _persistRejection(tx, TX_REJECTION_REASON.REVALIDATION_FAILED, sc.detail, { round });
          dropped++;
          continue;
        }
        if (sc.pendingCauseId) {
          scorePending.push({ tx, causeId: sc.pendingCauseId });
          // Enforced: decided after phase 1, so an unconfirmed cause never
          // holds the dedup slot of a change whose cause is confirmed.
          if (scoreEnforce) continue;
        }
      }

      // Business-rule guard — first-wins dedup for verdict txs and
      // reveal-window enforcement for jury reveals. Closes #15 (and the
      // multi-submitter race in #13: when N nodes' schedulers each
      // produce a verdict batch for the same dispute, only the first
      // ordered ADJUDICATION_RESULT/APPEAL_RESULT lands per ctid; later
      // duplicates and their score-update effects are dropped silently).
      const business = _validateBusinessRules(tx, validated, certTimestamp, round);
      if (!business.valid) {
        // In-batch duplicate: only safe to drop if the WINNING copy commits
        // this round , it can instead stale out and die later, orphaning the
        // content (244 registrations lost traceless, 2026-07-12). Hold it.
        if (business.duplicateOf) {
          dupHeld.push({ tx, winnerId: business.duplicateOf, error: business.error });
          continue;
        }
        log.debug(`Round ${round}: dropped ${tx.tx_type} ${tx.tx_id.slice(0, 16)} — ${business.error}`);
        _persistRejection(tx, _mapBusinessRuleReason(business.error), business.error, { round });
        dropped++;
        continue;
      }

      validated.push(tx);
      validatedIds.add(tx.tx_id);
    }

    // A score change whose cause sat later in this batch stands only if that
    // cause was accepted.
    for (const { tx, causeId } of scorePending) {
      if (!validatedIds.has(causeId) && scoreEnforce && dupHeld.some(h => h.tx.tx_id === causeId)
        && _scoreMayWait(tx, certTimestamp, validated)) {
        _metrics.score_cause_waiting++;
        scoreWaiting.push(tx);
        continue;
      }
      if (!validatedIds.has(causeId)) {
        const detail = _noteScoreCause(tx, { code: "no_cause" }, round, certTimestamp, scoreEnforce);
        if (scoreEnforce) {
          _persistRejection(tx, TX_REJECTION_REASON.REVALIDATION_FAILED, detail, { round });
          dropped++;
        }
        continue;
      }
      if (!scoreEnforce) continue;
      const business = _validateBusinessRules(tx, validated, certTimestamp, round);
      if (!business.valid) {
        _persistRejection(tx, _mapBusinessRuleReason(business.error), business.error, { round });
        dropped++;
        continue;
      }
      validated.push(tx);
      validatedIds.add(tx.tx_id);
    }

    // Phase 2: write all validated txs in one atomic transaction, in the
    // consensus order the anchor already fixed. No owner-chain ordering , the
    // cert DAG is the order; tamper-evidence is the content-addressed tx_id +
    // state_root, not a prev chain.
    let committed = 0;
    if (validated.length > 0) {
      try {
        dag.runInTransaction(() => {
          for (const tx of validated) {
            dag.addTx(tx);
            _applyDerivedState(tx, certTimestamp, round);
            committed++;
          }
          dag.deleteMempoolTxs(validated.map(t => t.tx_id));
        });
      } catch (err) {
        log.error(`Round ${round}: transaction commit failed — rolled back ${validated.length} txs: ${err.message}`);
        // Every rolled-back tx is silently lost: it passed phase-1
        // validation, never reached dag.txs, and the user has the
        // tip_id. Record each one so the outcome endpoint can answer.
        // Detail carries the underlying error for ops triage.
        const detail = `transaction rollback: ${err.message}`;
        for (const tx of validated) {
          _persistRejection(tx, TX_REJECTION_REASON.REVALIDATION_FAILED, detail, { round });
        }
        committed = 0;
        dropped += validated.length;
      }
    }

    // A score change whose cause is not on chain yet (a later certificate, a
    // split batch) goes back to the mempool until its wait runs out.
    for (const tx of scoreWaiting) {
      if (mempool && typeof mempool.addFront === "function") mempool.addFront(tx);
      else if (mempool && typeof mempool.add === "function") mempool.add(tx);
      else dag.saveMempoolTx(tx);
    }

    // Held in-batch duplicates: a true duplicate only if its winner COMMITTED
    // this round; otherwise the winner staled/waited and this copy may be the
    // content's only survivor , requeue it unchanged.
    for (const { tx, winnerId, error } of dupHeld) {
      if (dag.getTx(winnerId)) {
        _persistRejection(tx, _mapBusinessRuleReason(error), error, { round });
        dropped++;
        continue;
      }
      if (mempool && typeof mempool.addFront === "function") mempool.addFront(tx);
      else if (mempool && typeof mempool.add === "function") mempool.add(tx);
      else dag.saveMempoolTx(tx);
    }

    // Phase 3 (Commit 3): post-round triggers. Run once per round,
    // OUTSIDE the SQLite transaction above — both triggers submit
    // batches to mempool that land in a future round. Delegated to
    // dedicated modules so commit-handler stays focused on tx
    // application. Each trigger's failures are non-fatal — they don't
    // invalidate the round's tx commits; next round retries.
    if (verdictTrigger && certTimestamp > 0) {
      try {
        verdictTrigger.checkPending(certTimestamp, round);
      } catch (err) {
        log.warn(`Round ${round}: post-round verdict trigger failed: ${err.message}`);
      }
    }
    if (cleanRecordTrigger && certTimestamp > 0) {
      try {
        cleanRecordTrigger.checkPending(certTimestamp);
      } catch (err) {
        log.warn(`Round ${round}: post-round clean-record trigger failed: ${err.message}`);
      }
    }
    if (prescanReviewTrigger && certTimestamp > 0) {
      try {
        prescanReviewTrigger.checkPending(certTimestamp, round);
      } catch (err) {
        log.warn(`Round ${round}: post-round prescan-review trigger failed: ${err.message}`);
      }
    }
    if (prescanCompletionTrigger && certTimestamp > 0) {
      try {
        prescanCompletionTrigger.checkPending(certTimestamp, round);
      } catch (err) {
        log.warn(`Round ${round}: post-round prescan-completion failover trigger failed: ${err.message}`);
      }
    }

    if (committed > 0 || dropped > 0) {
      log.info(`Round ${round}: committed ${committed} txs, dropped ${dropped}`);
    }

    return { committed, dropped };
  }

  // ─── Business-rule guards (#13 + #15) ──────────────────────────────────

  /**
   * Apply tx-type-specific business rules at commit time. First-wins dedup
   * across `dag` (already-committed txs) and `validated` (txs in this same
   * round that have already passed all checks above). Returns `{valid: true}`
   * for accepted txs, `{valid: false, error: "..."}` for rejected ones.
   */
  function _validateBusinessRules(tx, validated, certTimestamp, round = 0) {
    const d = tx.data || {};

    // Phase A — first-wins dedup against committed history + same-batch siblings.
    const dedup = _dedupCheck(tx, validated, certTimestamp);
    if (!dedup.valid) return dedup;

    // Phase B — stateful pre-conditions (same predicate as the API service).
    // Time-window rules use `tx.timestamp` (user submit time, frozen in the
    // signed payload) so the accept/reject decision is identical on every
    // node; `certTimestamp` only gates rules that activate at an epoch.
    const txMs = tx.timestamp;
    return _statefulCheck(tx, txMs, round, certTimestamp);
  }

  /**
   * Same-round first-wins dedup. Phase 1 validates the whole batch before
   * Phase 2 writes any of it, so `_statefulCheck`'s committed-history guards
   * can't see a conflicting sibling that rode into this same round (it isn't
   * written yet). This scans `validated` — the siblings already accepted, in
   * canonical order — and drops the later duplicate, so only the first tx for
   * a given key commits. The cross-round half of each rule is in `_statefulCheck`.
   */
  function _dedupCheck(tx, validated, certTimestamp = 0) {
    const d = tx.data || {};

    // GH #112 Family B: revocation freeze. If this tx's actor identity is
    // being revoked in the same batch (REVOKE_* already in validated), drop
    // this tx. First-wins in canonical order: the freeze fires only when
    // REVOKE_* precedes the action in validated. If the action lands first,
    // both commit; cross-round _statefulCheck blocks future actions via
    // isRevoked() once the revocation commits.
    const actor = _actorTipId(tx);
    if (actor) {
      const inBatchRevoke = validated.find(
        t => REVOKE_TYPES.includes(t.tx_type) && t.data?.tip_id === actor
      );
      if (inBatchRevoke) {
        return {
          valid: false,
          error: `revocation freeze: ${tx.tx_type} dropped — ${actor} is being revoked this batch`,
        };
      }
    }

    switch (tx.tx_type) {

      case TX_TYPES.PRESCAN_COMPLETED: {
        // First-wins per ctid at VALIDATION, not just apply: fail-open
        // re-emissions were committing as no-ops (228 for 40 contents,
        // 2026-07-09 halt) and wedging the node's serialized owner lane.
        if (!d.ctid) return { valid: false, error: "missing ctid" };
        const rec = dag.getContent(d.ctid);
        if (rec && rec.prescan_status === "completed") {
          return { valid: false, error: `prescan already completed for ${d.ctid}` };
        }
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.PRESCAN_COMPLETED && t.data?.ctid === d.ctid
        );
        if (inBatch) return { valid: false, error: `PRESCAN_COMPLETED already in this batch for ${d.ctid}`, duplicateOf: inBatch.tx_id };
        return { valid: true };
      }

      case TX_TYPES.ADJUDICATION_RESULT: {
        if (!d.ctid) return { valid: false, error: "missing ctid" };
        const existing = dag.getTxsByTypeAndCtid(TX_TYPES.ADJUDICATION_RESULT, d.ctid);
        if (existing.length > 0) return { valid: false, error: `ADJUDICATION_RESULT already exists for ${d.ctid}` };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.ADJUDICATION_RESULT && t.data?.ctid === d.ctid
        );
        if (inBatch) return { valid: false, error: `ADJUDICATION_RESULT already in this batch for ${d.ctid}`, duplicateOf: inBatch.tx_id };
        return { valid: true };
      }

      case TX_TYPES.APPEAL_RESULT: {
        if (!d.ctid) return { valid: false, error: "missing ctid" };
        const existing = dag.getTxsByTypeAndCtid(TX_TYPES.APPEAL_RESULT, d.ctid);
        if (existing.length > 0) return { valid: false, error: `APPEAL_RESULT already exists for ${d.ctid}` };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.APPEAL_RESULT && t.data?.ctid === d.ctid
        );
        if (inBatch) return { valid: false, error: `APPEAL_RESULT already in this batch for ${d.ctid}`, duplicateOf: inBatch.tx_id };
        return { valid: true };
      }

      case TX_TYPES.APPEAL_FILED: {
        // Only the FIRST APPEAL_FILED per ctid is canonical. Auto-escalation
        // (Stage 2 NO_QUORUM) and user-filed appeals both go through this
        // gate; whichever lands first wins.
        if (!d.ctid) return { valid: true };
        const existing = dag.getTxsByTypeAndCtid(TX_TYPES.APPEAL_FILED, d.ctid);
        if (existing.length > 0) return { valid: false, error: `APPEAL_FILED already exists for ${d.ctid}` };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.APPEAL_FILED && t.data?.ctid === d.ctid
        );
        if (inBatch) return { valid: false, error: `APPEAL_FILED already in this batch for ${d.ctid}` };
        return { valid: true };
      }

      case TX_TYPES.SCORE_UPDATE: {
        // Dedup by (tip_id, ctid, reason). When N nodes' schedulers each
        // submit a verdict batch, the per-juror SCORE_UPDATEs all share
        // the same (tip_id, ctid, reason) tuple — only the first lands.
        // For non-jury SCORE_UPDATEs (clean-record bonus, content-retracted)
        // the same dedup key catches accidental duplicates without affecting
        // legitimate single-submitter calls.
        if (!d.tip_id || !d.reason) return { valid: true };
        const tipMatch = (t) => t.data?.tip_id === d.tip_id
          && (t.data?.ctid || null) === (d.ctid || null)
          && t.data?.reason === d.reason;
        const existing = dag.getTxsByType(TX_TYPES.SCORE_UPDATE).find(tipMatch);
        if (existing) return { valid: false, error: `SCORE_UPDATE for (${d.tip_id}, ${d.ctid || "—"}, ${d.reason}) already applied` };
        const inBatch = validated.find(t => t.tx_type === TX_TYPES.SCORE_UPDATE && tipMatch(t));
        if (inBatch) return { valid: false, error: `SCORE_UPDATE for (${d.tip_id}, ${d.ctid || "—"}, ${d.reason}) already in this batch` };

        // reg_credit cap (commit-time authority): the emitter's headroom read
        // lags under a burst, so re-check against committed + in-batch credits,
        // windowed on the frozen tx.timestamp (deterministic, never nowMs).
        const capActiveMs = config && Number.isFinite(config.regCreditCapActivationMs)
          ? config.regCreditCapActivationMs : REGISTER_CREDIT.CAP_ENFORCE_ACTIVATION_MS;
        if (tx.timestamp >= capActiveMs
          && String(d.reason || "").startsWith(REGISTER_CREDIT.AWARD_REASON_PREFIX)) {
          const priorCredits = dag.getTxsByType(TX_TYPES.SCORE_UPDATE)
            .concat(validated.filter(t => t.tx_type === TX_TYPES.SCORE_UPDATE));
          if (regCreditRemaining(regCreditSums(priorCredits, d.tip_id, tx.timestamp)) <= 0) {
            return { valid: false, error: `reg_credit rate cap reached for ${d.tip_id} (${d.ctid})` };
          }
        }

        return { valid: true };
      }

      case TX_TYPES.JURY_VOTE_COMMIT: {
        // In-batch dedup. canCommitVote (in _statefulCheck) checks DAG state,
        // but two commits from the same juror landed in the same round both
        // see "no existing commit" pre-batch. Drop the second so verdict
        // tally and score effects can't double-count a juror.
        if (!d.ctid || !d.juror_tip_id) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.JURY_VOTE_COMMIT
          && t.data?.ctid === d.ctid
          && t.data?.juror_tip_id === d.juror_tip_id
          && (!!t.data?.is_appeal) === (!!d.is_appeal));
        if (inBatch) return { valid: false, error: `duplicate JURY_VOTE_COMMIT in batch for (${d.ctid}, ${d.juror_tip_id})` };
        return { valid: true };
      }

      case TX_TYPES.JURY_VOTE_REVEAL: {
        if (!d.ctid || !d.juror_tip_id) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.JURY_VOTE_REVEAL
          && t.data?.ctid === d.ctid
          && t.data?.juror_tip_id === d.juror_tip_id
          && (!!t.data?.is_appeal) === (!!d.is_appeal));
        if (inBatch) return { valid: false, error: `duplicate JURY_VOTE_REVEAL in batch for (${d.ctid}, ${d.juror_tip_id})` };
        return { valid: true };
      }

      case TX_TYPES.COMMITTEE_ROTATION: {
        // §4 + #34: in-batch dedup only — the rest of the rotation-validity
        // checks (monotonic rotation_number, effective_round, structural,
        // crypto) live in `rules.canCommitteeRotation` which runs from
        // `_statefulCheck` so the proposer side and commit-handler share
        // one predicate (issue #14 pattern).
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.COMMITTEE_ROTATION && t.data?.rotation_number === d.rotation_number
        );
        if (inBatch) return { valid: false, error: `rotation_number ${d.rotation_number} already in this batch` };
        return { valid: true };
      }

      case TX_TYPES.LINK_PLATFORM: {
        // In-batch dedup. The committed-history first-wins guard lives in
        // linkPlatformSchema.verifyTx (active-link check); two siblings in
        // the same batch both see no committed row, so drop the second
        // here before _applyDerivedState's upsert silently overwrites.
        if (!d.tip_id || !d.platform) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.LINK_PLATFORM
          && t.data?.tip_id === d.tip_id
          && t.data?.platform === d.platform);
        if (inBatch) return { valid: false, error: `duplicate LINK_PLATFORM in batch for (${d.tip_id}, ${d.platform})` };
        return { valid: true };
      }

      case TX_TYPES.UNLINK_PLATFORM: {
        if (!d.tip_id || !d.platform) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.UNLINK_PLATFORM
          && t.data?.tip_id === d.tip_id
          && t.data?.platform === d.platform);
        if (inBatch) return { valid: false, error: `duplicate UNLINK_PLATFORM in batch for (${d.tip_id}, ${d.platform})` };
        return { valid: true };
      }

      // Org roster: the schema's verifyTx sees committed rows only, so two
      // siblings in one batch both pass it. Dedup per (org, member) here so
      // the seat limit and the one-open-invite rule hold inside a batch too.
      case TX_TYPES.ORG_MEMBER_INVITED:
      case TX_TYPES.ORG_MEMBER_ADDED: {
        if (!d.org_tip_id || !d.member_tip_id) return { valid: true };
        const inBatch = validated.find(t =>
          (t.tx_type === TX_TYPES.ORG_MEMBER_INVITED || t.tx_type === TX_TYPES.ORG_MEMBER_ADDED)
          && t.data?.org_tip_id === d.org_tip_id
          && t.data?.member_tip_id === d.member_tip_id);
        if (inBatch) return { valid: false, error: `duplicate roster change in batch for (${d.org_tip_id}, ${d.member_tip_id})` };
        if (tx.tx_type === TX_TYPES.ORG_MEMBER_INVITED) {
          // Earlier invites in this batch count against the open and daily
          // caps the committed-row check cannot see.
          const inBatchInvites = validated.filter(t =>
            t.tx_type === TX_TYPES.ORG_MEMBER_INVITED && t.data?.org_tip_id === d.org_tip_id).length;
          const openNow = orgRoster.openInvites(dag, d.org_tip_id, tx.timestamp).length;
          if (openNow + inBatchInvites >= orgRoster.openInviteLimit(dag, d.org_tip_id, tx.timestamp)) {
            return { valid: false, error: `open invite cap reached for ${d.org_tip_id} in this batch` };
          }
          const dayNow = orgRoster.invitesInLastDay(dag, d.org_tip_id, tx.timestamp).length;
          if (dayNow + inBatchInvites >= orgRoster.dayInviteLimit(dag, d.org_tip_id, tx.timestamp)) {
            return { valid: false, error: `daily invite cap reached for ${d.org_tip_id} in this batch` };
          }
        }
        if (tx.tx_type === TX_TYPES.ORG_MEMBER_ADDED) {
          // One outcome per invite per batch: an earlier cancel (or accept)
          // of this invite wins.
          const closed = validated.find(t =>
            (t.tx_type === TX_TYPES.ORG_MEMBER_INVITE_CANCELLED || t.tx_type === TX_TYPES.ORG_MEMBER_ADDED)
            && t.data?.invite_tx_id === d.invite_tx_id);
          if (closed) return { valid: false, error: `invite ${d.invite_tx_id} already closed in this batch` };
          // Earlier acceptances in this batch already hold seats the
          // committed-row limit check cannot see.
          const inBatchSeats = validated.filter(t =>
            t.tx_type === TX_TYPES.ORG_MEMBER_ADDED && t.data?.org_tip_id === d.org_tip_id).length;
          const freeSeats = orgRoster.memberLimit(dag, d.org_tip_id, tx.timestamp) - orgRoster.activeMembers(dag, d.org_tip_id).length;
          if (inBatchSeats >= freeSeats) return { valid: false, error: `no free seat left for ${d.org_tip_id} in this batch` };
        }
        return { valid: true };
      }

      case TX_TYPES.ORG_MEMBER_REMOVED: {
        if (!d.add_tx_id) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.ORG_MEMBER_REMOVED && t.data?.add_tx_id === d.add_tx_id);
        if (inBatch) return { valid: false, error: `duplicate ORG_MEMBER_REMOVED in batch for ${d.add_tx_id}` };
        return { valid: true };
      }

      case TX_TYPES.ORG_MEMBER_ROLES_CHANGED: {
        // One change per membership per batch, and none after that
        // membership's removal earlier in the batch: both were checked
        // against the same committed row.
        if (!d.add_tx_id) return { valid: true };
        const clash = validated.find(t =>
          (t.tx_type === TX_TYPES.ORG_MEMBER_ROLES_CHANGED || t.tx_type === TX_TYPES.ORG_MEMBER_REMOVED)
          && t.data?.add_tx_id === d.add_tx_id);
        if (clash) return { valid: false, error: `${clash.tx_type} already in batch for ${d.add_tx_id}` };
        return { valid: true };
      }

      case TX_TYPES.ORG_MEMBER_INVITE_CANCELLED: {
        // One outcome per invite per batch: a cancel and an accept of the
        // same invite cannot both land.
        if (!d.invite_tx_id) return { valid: true };
        const inBatch = validated.find(t =>
          (t.tx_type === TX_TYPES.ORG_MEMBER_INVITE_CANCELLED || t.tx_type === TX_TYPES.ORG_MEMBER_ADDED)
          && t.data?.invite_tx_id === d.invite_tx_id);
        if (inBatch) return { valid: false, error: `invite ${d.invite_tx_id} already closed in this batch` };
        return { valid: true };
      }

      // Siblings in one batch all extend the same committed head, so only the
      // first snapshot per domain can be the next link.
      case TX_TYPES.SITE_SNAPSHOT: {
        if (typeof d.domain !== "string") return { valid: true };
        const inBatch = validated.find(t => t.tx_type === TX_TYPES.SITE_SNAPSHOT && t.data?.domain === d.domain);
        if (inBatch) return { valid: false, error: `${siteSnapshotSchema.STALE}: another snapshot of ${d.domain} is in this batch` };
        return { valid: true };
      }

      // AG-7: in-batch dedup for registration tx types. Phase 1 validates
      // all txs before Phase 2 writes anything, so two competing txs for the
      // same entity both see "not yet registered" in _statefulCheck and both
      // pass. Without this check both land in `validated` and Phase 2 commits
      // them. The _applyDerivedState guards skip the second entity write, but
      // the second tx is an orphaned committed tx with no effect — and for
      // REGISTER_IDENTITY the dedup_hash guard skips recording the hash while
      // the identity guard still passes (different tip_id), creating two
      // identities for one human. Drop the second tx here in canonical order.

      case TX_TYPES.REGISTER_IDENTITY: {
        if (!d.tip_id) return { valid: true };
        const inBatchByTipId = validated.find(t =>
          t.tx_type === TX_TYPES.REGISTER_IDENTITY && t.data?.tip_id === d.tip_id
        );
        if (inBatchByTipId) return { valid: false, error: `REGISTER_IDENTITY already in this batch for ${d.tip_id}` };
        if (d.dedup_hash) {
          const inBatchByDedup = validated.find(t => _claimsDedupHash(t, d.dedup_hash));
          if (inBatchByDedup) return { valid: false, error: `REGISTER_IDENTITY in-batch dedup_hash collision for ${d.tip_id}` };
        }
        return { valid: true };
      }

      // One attach per organization per batch, and a hash claimed once across
      // both claiming tx types, whichever comes first in canonical order.
      case TX_TYPES.ORG_REGISTRY_ATTACHED: {
        const sameOrg = validated.find(t => t.tx_type === TX_TYPES.ORG_REGISTRY_ATTACHED && t.data?.tip_id === d.tip_id);
        if (sameOrg) return { valid: false, error: `ORG_REGISTRY_ATTACHED already in this batch for ${d.tip_id}` };
        if (d.dedup_hash && validated.find(t => _claimsDedupHash(t, d.dedup_hash))) {
          return { valid: false, error: `ORG_REGISTRY_ATTACHED in-batch dedup_hash collision for ${d.tip_id}` };
        }
        return { valid: true };
      }

      case TX_TYPES.REGISTER_CONTENT: {
        if (!d.ctid) return { valid: true };
        const takeoverClash = _takeoverClash(tx, validated, certTimestamp);
        if (takeoverClash) return takeoverClash;
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.REGISTER_CONTENT && t.data?.ctid === d.ctid
        );
        if (inBatch) return { valid: false, error: `REGISTER_CONTENT already in this batch for ${d.ctid}`, duplicateOf: inBatch.tx_id };
        // In-batch URL exclusivity. The committed-history half lives in
        // rules.canRegisterContent (via _statefulCheck); two same-round
        // registrations claiming the same registered_url both see clean
        // committed state there, so drop the second here in canonical
        // order — otherwise one URL commits bound to two CTIDs.
        const urls = Array.isArray(d.registered_urls)
          ? d.registered_urls.filter(u => typeof u === "string" && u)
          : [];
        if (urls.length > 0) {
          // UPDATE_REGISTERED_URLS counts too: ordered before a register that
          // claims the same url, its urls are not committed yet, so only this
          // in-batch scan stops the url binding to two CTIDs.
          const urlHit = validated.find(t =>
            (t.tx_type === TX_TYPES.REGISTER_CONTENT || t.tx_type === TX_TYPES.UPDATE_REGISTERED_URLS)
            && Array.isArray(t.data?.registered_urls)
            && t.data.registered_urls.some(u => urls.includes(u)));
          if (urlHit) {
            return { valid: false, error: `registered_url already claimed in this batch (CTID: ${urlHit.data.ctid})` };
          }
        }
        return { valid: true };
      }

      case TX_TYPES.VP_REGISTERED: {
        if (!d.vp_id) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.VP_REGISTERED && t.data?.vp_id === d.vp_id
        );
        if (inBatch) return { valid: false, error: `VP_REGISTERED already in this batch for ${d.vp_id}` };
        return { valid: true };
      }

      case TX_TYPES.NODE_REGISTERED: {
        if (!d.node_id) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.NODE_REGISTERED && t.data?.node_id === d.node_id
        );
        if (inBatch) return { valid: false, error: `NODE_REGISTERED already in this batch for ${d.node_id}` };
        return { valid: true };
      }

      case TX_TYPES.NODE_ENDPOINT_UPDATED: {
        // Envelope signature already binds data.node_id to the node's
        // registered key (NODE_ENVELOPE contract) — only the node itself
        // can produce a valid update. Here: shape + existence + monotonic
        // timestamp guard to prevent stale tx replay from reverting api_endpoint.
        try {
          nodeEndpointUpdateSchema.validateRequest(d);
        } catch (err) {
          return { valid: false, error: err.error || String(err) };
        }
        const existingNode = dag.getNode(d.node_id);
        if (!existingNode) {
          return { valid: false, error: `NODE_ENDPOINT_UPDATED for unknown node ${d.node_id}` };
        }
        // One endpoint update per node per batch (first-wins). The monotonic
        // guard below reads COMMITTED state, so two updates for the same node in
        // ONE batch would both pass Phase 1 and apply last-wins in Phase 2 — a
        // stale one ordered last would revert api_endpoint AND move updated_at
        // backwards. Drop the second here so only the first-in-canonical-order
        // (which still must clear the monotonic guard) commits.
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.NODE_ENDPOINT_UPDATED && t.data?.node_id === d.node_id);
        if (inBatch) return { valid: false, error: `duplicate NODE_ENDPOINT_UPDATED in batch for ${d.node_id}` };
        // Monotonic-replay guard (cross-round): reject any update not strictly
        // after the node's last update. Equal timestamps are also rejected —
        // ambiguous ordering on the same ms.
        if (existingNode.updated_at !== null &&
          existingNode.updated_at !== undefined &&
          tx.timestamp <= existingNode.updated_at) {
          return {
            valid: false,
            error: `NODE_ENDPOINT_UPDATED rejected: tx.timestamp ${tx.timestamp} is not strictly after updated_at ${existingNode.updated_at}`,
          };
        }
        return { valid: true };
      }

      case TX_TYPES.INTEREST_REGISTERED: {
        if (!d.slug) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.INTEREST_REGISTERED && t.data?.slug === d.slug
        );
        if (inBatch) return { valid: false, error: `INTEREST_REGISTERED already in this batch for slug ${d.slug}` };
        return { valid: true };
      }

      // GH #87 (AG-7 follow-up): in-batch dedup for the remaining
      // state-changing tx types. Same Phase-1 racing seam as the
      // REGISTER_* block above — committed-history first-wins lives in
      // _statefulCheck (rules/schema verifyTx); these cases only close
      // the same-batch window that Phase 2 hasn't written yet.
      // (Caveat: auto:true disputes bypass _statefulCheck entirely, so
      // their cross-batch dedup is NOT covered — only the same-batch
      // window is closed here.)

      case TX_TYPES.CONTENT_DISPUTED: {
        // One dispute per ctid per batch — two disputers racing in one
        // round would deduct two stakes but only one jury can resolve.
        // Covers auto (cascade/trigger) disputes too: a user dispute and
        // an auto-escalation for the same ctid collapse to the first.
        if (!d.ctid) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.CONTENT_DISPUTED && t.data?.ctid === d.ctid);
        if (inBatch) return { valid: false, error: `duplicate CONTENT_DISPUTED in batch for ${d.ctid}` };
        // GH #112 Family A: cross-type content-status conflict guard.
        const sibling = validated.find(t =>
          CONTENT_STATUS_MUTATORS.includes(t.tx_type) && t.tx_type !== TX_TYPES.CONTENT_DISPUTED && t.data?.ctid === d.ctid);
        if (sibling) return { valid: false, error: `content-status conflict in batch: ${sibling.tx_type} already accepted for ${d.ctid}` };
        return { valid: true };
      }

      case TX_TYPES.PRESCAN_REVIEW_TRIGGERED: {
        // One open-review trigger per ctid per batch. The trigger's
        // leader gate can be bypassed (multi-node race / byzantine peer);
        // the trigger module itself documents that the commit-handler
        // dedupes racing triggers — this is the in-batch half (the
        // committed-history half is getOpenPrescanReviewByCtid in _statefulCheck).
        if (!d.ctid) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.PRESCAN_REVIEW_TRIGGERED && t.data?.ctid === d.ctid);
        if (inBatch) return { valid: false, error: `duplicate PRESCAN_REVIEW_TRIGGERED in batch for ${d.ctid}` };
        // GH #112 Family A: cross-type content-status conflict guard.
        const sibling = validated.find(t =>
          CONTENT_STATUS_MUTATORS.includes(t.tx_type) && t.tx_type !== TX_TYPES.PRESCAN_REVIEW_TRIGGERED && t.data?.ctid === d.ctid);
        if (sibling) return { valid: false, error: `content-status conflict in batch: ${sibling.tx_type} already accepted for ${d.ctid}` };
        return { valid: true };
      }

      case TX_TYPES.PRESCAN_REVIEW_DISMISSED:
      case TX_TYPES.PRESCAN_REVIEW_CONFIRMED:
      case TX_TYPES.PRESCAN_REVIEW_RECUSED:
      case TX_TYPES.PRESCAN_REVIEW_CLAIMED:
      case TX_TYPES.PRESCAN_REVIEW_CLOSED: {
        // Cross-type: each review_id gets exactly ONE terminal decision
        // per batch. Real collisions: reviewer decision racing the
        // scheduler's SLA auto-recuse at the 48h boundary, or a desk claim.
        if (tx.tx_type === TX_TYPES.PRESCAN_REVIEW_CLAIMED && !d.review_id) {
          // Pickup of a waiting post: one status change per ctid per batch
          // (races the automatic trigger and any other status mutator).
          if (!d.ctid) return { valid: true };
          const sibling = validated.find(t =>
            CONTENT_STATUS_MUTATORS.includes(t.tx_type) && t.data?.ctid === d.ctid);
          if (sibling) return { valid: false, error: `content-status conflict in batch: ${sibling.tx_type} already accepted for ${d.ctid}` };
          return { valid: true };
        }
        if (!d.review_id) return { valid: true };
        const TERMINAL_TYPES = [
          TX_TYPES.PRESCAN_REVIEW_DISMISSED,
          TX_TYPES.PRESCAN_REVIEW_CONFIRMED,
          TX_TYPES.PRESCAN_REVIEW_RECUSED,
          TX_TYPES.PRESCAN_REVIEW_CLAIMED,
          TX_TYPES.PRESCAN_REVIEW_CLOSED,
        ];
        const inBatch = validated.find(t =>
          TERMINAL_TYPES.includes(t.tx_type) && t.data?.review_id === d.review_id);
        if (inBatch) return { valid: false, error: `duplicate prescan-review terminal decision in batch for ${d.review_id}` };
        // The no-show auto-confirm and the close each write a new review
        // row and flip the content status, so they take the same
        // content-status conflict guard as a trigger.
        if (((tx.tx_type === TX_TYPES.PRESCAN_REVIEW_CONFIRMED && d.auto) || tx.tx_type === TX_TYPES.PRESCAN_REVIEW_CLOSED) && d.ctid) {
          const sibling = validated.find(t =>
            CONTENT_STATUS_MUTATORS.includes(t.tx_type) && t.data?.ctid === d.ctid);
          if (sibling) return { valid: false, error: `content-status conflict in batch: ${sibling.tx_type} already accepted for ${d.ctid}` };
        }
        return { valid: true };
      }

      case TX_TYPES.KEY_ROTATED:
      case TX_TYPES.KEY_RECOVERY: {
        // Cross-type: at most ONE key transition per tip_id per batch.
        // Both types close + open entity_keys rows; two in one batch
        // corrupt the active-key invariant that KA-2 (PR #74) restored.
        if (!d.tip_id) return { valid: true };
        const KEY_TRANSITION_TYPES = [TX_TYPES.KEY_ROTATED, TX_TYPES.KEY_RECOVERY];
        const inBatch = validated.find(t =>
          KEY_TRANSITION_TYPES.includes(t.tx_type) && t.data?.tip_id === d.tip_id);
        if (inBatch) return { valid: false, error: `duplicate key transition in batch for ${d.tip_id}` };
        return { valid: true };
      }

      case TX_TYPES.REVOKE_VOLUNTARY:
      case TX_TYPES.REVOKE_VP:
      case TX_TYPES.REVOKE_DECEASED:
      case TX_TYPES.REVOKE_DEVICE: {
        // Cross-type: all four revoke the whole identity
        // (dag.addRevocation(d.tip_id, ...)) — any pair for the same
        // tip_id in one batch conflicts. First in canonical order wins.
        // REVOKE_TYPES is hoisted above the switch.
        if (!d.tip_id) return { valid: true };
        const inBatch = validated.find(t =>
          REVOKE_TYPES.includes(t.tx_type) && t.data?.tip_id === d.tip_id);
        if (inBatch) return { valid: false, error: `duplicate REVOKE_* in batch for ${d.tip_id}` };
        return { valid: true };
      }

      case TX_TYPES.UPDATE_ORIGIN: {
        // One origin update per ctid per batch. Committed-history limit
        // (single update ever) lives in rules.canUpdateOrigin.
        if (!d.ctid) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.UPDATE_ORIGIN && t.data?.ctid === d.ctid);
        if (inBatch) return { valid: false, error: `duplicate UPDATE_ORIGIN in batch for ${d.ctid}` };
        // GH #112 Family A: cross-type content-status conflict guard.
        const sibling = validated.find(t =>
          CONTENT_STATUS_MUTATORS.includes(t.tx_type) && t.tx_type !== TX_TYPES.UPDATE_ORIGIN && t.data?.ctid === d.ctid);
        if (sibling) return { valid: false, error: `content-status conflict in batch: ${sibling.tx_type} already accepted for ${d.ctid}` };
        return { valid: true };
      }

      case TX_TYPES.UPDATE_REGISTERED_URLS: {
        // One url update per ctid per batch. Not a content-status mutator, so
        // no Family A sibling guard: it doesn't compete with dispute/verify.
        if (!d.ctid) return { valid: true };
        const takeoverClash = _takeoverClash(tx, validated, certTimestamp);
        if (takeoverClash) return takeoverClash;
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.UPDATE_REGISTERED_URLS && t.data?.ctid === d.ctid);
        if (inBatch) return { valid: false, error: `duplicate UPDATE_REGISTERED_URLS in batch for ${d.ctid}` };
        // URL exclusivity for NEWLY-ADDED urls (not already on this ctid): a url
        // must not be live-claimed by another ctid. Same listContent({url})
        // primitive REGISTER_CONTENT uses (canRegisterContent committed side +
        // in-batch scan), so committed + same-round enforcement is store-identical.
        const rec = dag.getContent(d.ctid);
        const owned = new Set(Array.isArray(rec?.registered_urls) ? rec.registered_urls : []);
        const added = (Array.isArray(d.registered_urls) ? d.registered_urls : [])
          .filter(u => typeof u === "string" && u && !owned.has(u));
        // A takeover named in url_takeovers is not a conflict here; whether
        // the list is exactly right is decided in _statefulCheck.
        const takenBack = new Set(_takeoversOf(tx, certTimestamp).map(t => t && `${t.url}\n${t.ctid}`));
        for (const u of added) {
          const claimants = typeof dag.listContent === "function" ? dag.listContent({ url: u, limit: 100 }) : [];
          const live = claimants.find(c => c.ctid !== d.ctid && c.status !== CONTENT_STATUS.RETRACTED && !takenBack.has(`${u}\n${c.ctid}`));
          if (live) return { valid: false, error: `registered_url already claimed by another content (CTID: ${live.ctid}): ${u}` };
        }
        if (added.length > 0) {
          const batchHit = validated.find(t =>
            (t.tx_type === TX_TYPES.REGISTER_CONTENT || t.tx_type === TX_TYPES.UPDATE_REGISTERED_URLS)
            && t.data?.ctid !== d.ctid
            && Array.isArray(t.data?.registered_urls)
            && t.data.registered_urls.some(u => added.includes(u)));
          if (batchHit) return { valid: false, error: `registered_url already claimed in this batch (CTID: ${batchHit.data.ctid})` };
        }
        return { valid: true };
      }

      case TX_TYPES.CONTENT_RETRACTED: {
        // State write is idempotent, and the paired SCORE_UPDATE is
        // already collapsed by the SCORE_UPDATE (tip_id, ctid, reason)
        // dedup above. Dropping the sibling here prevents an orphaned
        // committed tx and matches canRetract's cross-round 409.
        if (!d.ctid) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.CONTENT_RETRACTED && t.data?.ctid === d.ctid);
        if (inBatch) return { valid: false, error: `duplicate CONTENT_RETRACTED in batch for ${d.ctid}` };
        // GH #112 Family A: cross-type content-status conflict guard.
        const sibling = validated.find(t =>
          CONTENT_STATUS_MUTATORS.includes(t.tx_type) && t.tx_type !== TX_TYPES.CONTENT_RETRACTED && t.data?.ctid === d.ctid);
        if (sibling) return { valid: false, error: `content-status conflict in batch: ${sibling.tx_type} already accepted for ${d.ctid}` };
        return { valid: true };
      }

      case TX_TYPES.CONTENT_VERIFIED: {
        // One verification per (verifier, ctid) per batch. Committed
        // history is guarded by dag.hasVerification in rules.canVerify.
        // Note: same-type dedup uses (verifier_tip_id, ctid) — two
        // different verifiers for the same content are both valid.
        // Cross-type (Family A) uses ctid alone: any status-mutating
        // sibling blocks verification regardless of verifier identity.
        // A CONTENT_VERIFIED without a verifier identity is malformed and
        // cannot be a meaningful status mutation — skip both dedup checks.
        if (!d.ctid || !d.verifier_tip_id) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.CONTENT_VERIFIED
          && t.data?.ctid === d.ctid
          && t.data?.verifier_tip_id === d.verifier_tip_id);
        if (inBatch) return { valid: false, error: `duplicate CONTENT_VERIFIED in batch for (${d.verifier_tip_id}, ${d.ctid})` };
        // GH #112 Family A: cross-type content-status conflict guard (ctid-only key).
        const sibling = validated.find(t =>
          CONTENT_STATUS_MUTATORS.includes(t.tx_type) && t.tx_type !== TX_TYPES.CONTENT_VERIFIED && t.data?.ctid === d.ctid);
        if (sibling) return { valid: false, error: `content-status conflict in batch: ${sibling.tx_type} already accepted for ${d.ctid}` };
        return { valid: true };
      }

      case TX_TYPES.BIND_DOMAIN: {
        // One bind per domain per batch — keyed on domain alone, NOT
        // (tip_id, domain): rules.canBindDomain enforces first-wins for
        // committed history only, so two different claimants in one
        // batch would both pass Phase 1 and the second would win via
        // saveDomainBinding's upsert, inverting first-wins. Domain-only
        // keying closes both the same-claimant and cross-claimant
        // same-batch races. (Deviation from #87's proposed snippet,
        // which keyed on (tip_id, domain) — see PR discussion.)
        if (!d.domain) return { valid: true };
        // From website protection on, "www.x" and "x" are one site, so
        // they share the key (same race, two spellings).
        const sameSite = rules.websiteProtectionOn(tx.timestamp)
          ? (a, b) => rules.siteKey(a) === rules.siteKey(b)
          : (a, b) => a === b;
        // With the quorum rule each node's BIND_DOMAIN is one attestation, so
        // several nodes may attest a site in one batch, once each.
        const perNode = domainQuorumOn(_siteAt(Number(tx.timestamp), certTimestamp));
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.BIND_DOMAIN && typeof t.data?.domain === "string" && sameSite(t.data.domain, d.domain)
          && (!perNode || t.data.node_id === d.node_id));
        if (inBatch) return { valid: false, error: `duplicate BIND_DOMAIN in batch for domain ${d.domain}` };
        return { valid: true };
      }

      case TX_TYPES.UNBIND_DOMAIN: {
        // A domain has exactly one binding — one unbind per domain per
        // batch. No emitter exists yet (reserved for revocation cascade);
        // the guard future-proofs the seam before the path is wired.
        if (!d.domain) return { valid: true };
        const inBatch = validated.find(t =>
          t.tx_type === TX_TYPES.UNBIND_DOMAIN && t.data?.domain === d.domain);
        if (inBatch) return { valid: false, error: `duplicate UNBIND_DOMAIN in batch for ${d.domain}` };
        return { valid: true };
      }

      default:
        return { valid: true };
    }
  }

  /**
   * State-dependent + time-window pre-condition re-check using the same
   * `validators/business-rules` predicates the API service called.
   *
   * Identical predicate at both call sites is the whole point: API rejects
   * fast at submission; commit-handler drops silently if state changed
   * between submit and commit (e.g. content disputed or author revoked
   * mid-flight). Closes the silent-divergence gap multi-node #14.
   */
  // Website protection decides on the later of tx.timestamp and the
  // certificate's time: tx.timestamp is chosen by the submitting node and is
  // not covered by the user's signature, so a backdated stamp must never
  // slip a page past the activation or a live binding. certTimestamp is the
  // same on every node, so the decision stays deterministic.
  // A takeover and a URL update of the record it takes from cannot share a
  // batch: applied in order, the update would put the address back on the
  // old record after the takeover removed it, leaving it on two records.
  // Whichever came first wins; the other is dropped and can be resubmitted.
  function _takeoverClash(tx, validated, certTimestamp) {
    const d = tx.data || {};
    const losers = new Set(_takeoversOf(tx, certTimestamp).map(t => t && t.ctid));
    for (const v of validated) {
      if (v.tx_type === TX_TYPES.UPDATE_REGISTERED_URLS && losers.has(v.data?.ctid)) {
        return { valid: false, error: `takeover of ${v.data.ctid} conflicts with its URL update in this batch` };
      }
      if (tx.tx_type === TX_TYPES.UPDATE_REGISTERED_URLS
        && _takeoversOf(v, certTimestamp).some(t => t && t.ctid === d.ctid)) {
        return { valid: false, error: `URL update of ${d.ctid} conflicts with a takeover from it in this batch` };
      }
    }
    return null;
  }

  // url_takeovers counts only from the takeover activation (judged like every
  // website rule, on the later of tx.timestamp and the certificate time).
  function _takeoversOf(tx, certTimestamp) {
    const d = tx.data || {};
    if (!Array.isArray(d.url_takeovers) || !d.url_takeovers.length) return [];
    return rules.takeoverOn(_siteAt(tx.timestamp, certTimestamp)) ? d.url_takeovers : [];
  }

  // Owner takeover: the records named in url_takeovers lose that address.
  // The list was checked against committed state in _statefulCheck, so this
  // is deterministic on every node. Each record keeps its CTID.
  function _applyUrlTakeovers(tx, certTimestamp) {
    const d = tx.data || {};
    const list = _takeoversOf(tx, certTimestamp);
    if (!list.length) return;
    // Read cache for record views and Inboxes; not consensus state, so it must
    // never stop a commit.
    try { noteTakeovers(dag, d, tx.timestamp); } catch (e) { log.warn(`url-takeovers cache: ${e.message}`); }
    for (const t of list) {
      const rec = t && t.ctid ? dag.getContent(t.ctid) : null;
      if (!rec || !Array.isArray(rec.registered_urls)) continue;
      dag.updateContentUrls(t.ctid, rec.registered_urls.filter(u => u !== t.url));
    }
  }

  function _siteAt(txMs, certTimestamp) {
    return Math.max(Number.isFinite(txMs) ? txMs : 0, Number.isFinite(certTimestamp) ? certTimestamp : 0);
  }

  // A claim of an open review names the review, not the post.
  function _reviewCtid(d) {
    return d.ctid || dag.getPrescanReview(d.review_id)?.ctid || null;
  }

  function _statefulCheck(tx, now, commitRound = 0, certTimestamp = 0) {
    const d = tx.data || {};
    switch (tx.tx_type) {

      case TX_TYPES.REGISTER_IDENTITY: {
        const r = rules.canRegisterIdentity(dag, { tip_id: d.tip_id, dedup_hash: d.dedup_hash, vp_id: d.vp_id });
        if (!r.valid) return { valid: false, error: r.error.message };
        try {
          registerIdentitySchema.checkActivationRules(d, certTimestamp > 0 ? certTimestamp : now, {
            labIssuedOrgsActivationMs: config ? config.labIssuedOrgsActivationMs : undefined,
          });
        } catch (err) {
          if (err && err.status) return { valid: false, error: err.error };
          throw err;
        }
        return { valid: true };
      }

      case TX_TYPES.VP_REGISTERED: {
        const r = rules.canRegisterVp(dag, { vp_id: d.vp_id });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.NODE_REGISTERED: {
        const r = rules.canRegisterNode(dag, { node_id: d.node_id });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.REGISTER_CONTENT: {
        const r = rules.canRegisterContent(dag, {
          signer_tip_id: d.signer_tip_id, ctid: d.ctid, origin_code: d.origin_code,
          registered_urls: d.registered_urls, at_ms: _siteAt(now, certTimestamp),
          url_takeovers: d.url_takeovers, extras: d.extras, parent_url: d.parent_url, content_hash: d.content_hash,
        });
        if (!r.valid) return { valid: false, error: r.error.message };
        // Authors: DAG presence, type, org roster and extra roles, activation-gated.
        const a = contentRegisterSchema.verifyAuthors(tx, dag, {
          ..._orgMemberOpts(),
          authorExtraRolesActivationMs: config ? config.authorExtraRolesActivationMs : undefined,
          atMs: certTimestamp > 0 ? certTimestamp : now,
        });
        return a.ok ? { valid: true } : { valid: false, error: a.error };
      }

      case TX_TYPES.CONTENT_VERIFIED: {
        const r = rules.canVerify(dag, { ctid: d.ctid, verifier_tip_id: d.verifier_tip_id }, { now, gateAt: _siteAt(now, certTimestamp) });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.UPDATE_ORIGIN: {
        const r = rules.canUpdateOrigin(dag, {
          ctid: d.ctid, author_tip_id: d.author_tip_id, new_origin_code: d.new_origin_code,
        }, { now });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.UPDATE_REGISTERED_URLS: {
        const r = rules.canUpdateRegisteredUrls(dag, { ctid: d.ctid, author_tip_id: d.author_tip_id, registered_urls: d.registered_urls, at_ms: _siteAt(now, certTimestamp), url_takeovers: d.url_takeovers });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.CONTENT_RETRACTED: {
        const r = rules.canRetract(dag, { ctid: d.ctid, author_tip_id: d.author_tip_id });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.BIND_DOMAIN: {
        // Closes the gossip-bypass gap: a peer-submitted tx that didn't go
        // through the API service's 409 still hits the same predicate here.
        const r = rules.canBindDomain(dag, { tip_id: d.tip_id, domain: d.domain, at_ms: _siteAt(now, certTimestamp) });
        if (!r.valid) return { valid: false, error: r.error.message };
        // Schema-level state checks: node active, claimant is an active
        // organization, user's claim_signature attestation still verifies.
        // GH #51 split — node binding signature is verified by the
        // unified dispatcher; this is the non-signature state piece.
        const s = bindDomainSchema.verifyTx(tx, dag, { atMs: _siteAt(now, certTimestamp), certMs: certTimestamp });
        return s.ok ? { valid: true } : { valid: false, error: s.error };
      }

      case TX_TYPES.UNBIND_DOMAIN: {
        // Schema's verifyUnbindTx checks emitting node is active, payload
        // shape, and that the domain has a current binding to unbind; from
        // the release activation, who may unbind. Node signature and the
        // owner's release cosignature are verified by the unified dispatcher.
        const s = bindDomainSchema.verifyUnbindTx(tx, dag, { atMs: _siteAt(Number(tx.timestamp), certTimestamp) });
        return s.ok ? { valid: true } : { valid: false, error: s.error };
      }

      case TX_TYPES.CONTENT_DISPUTED: {
        // Cascade-issued disputes (auto: true, e.g. REVOKE_VP cascade) bypass
        // the disputer-score / state predicates because the issuer is the node
        // itself, not a TIP-ID with a score. They still pass through dedup.
        if (d.auto) {
          // Any state: a slot the close already ended must not reopen the post.
          if (d.source_review_id && _reviewCloseActive(certTimestamp)
            && prescanReviewClosedSchema.isCapReview(dag.getPrescanReview(d.source_review_id))) {
            return { valid: false, error: `auto dispute of a no-show cap review for ${d.ctid} after the review close activation` };
          }
          const a = rules.canAutoDispute(dag, { ctid: d.ctid }, { at_ms: _siteAt(now, certTimestamp) });
          return a.valid ? { valid: true } : { valid: false, error: a.error.message };
        }
        const r = rules.canDispute(dag, scoring, { ctid: d.ctid, disputer_tip_id: d.disputer_tip_id }, { now, gateAt: _siteAt(now, certTimestamp) });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.JURY_VOTE_COMMIT: {
        const r = rules.canCommitVote(dag, {
          ctid: d.ctid, juror_tip_id: d.juror_tip_id, is_appeal: !!d.is_appeal,
        }, { now });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.JURY_VOTE_REVEAL: {
        const r = rules.canRevealVote(dag, {
          ctid: d.ctid, juror_tip_id: d.juror_tip_id, is_appeal: !!d.is_appeal,
          vote: d.vote, salt: d.salt,
        }, { now, shake256 });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.APPEAL_FILED: {
        // SYSTEM_AUTO_ESCALATION (Stage-2 NO_QUORUM) bypasses canFileAppeal:
        // the prereq ADJUDICATION_RESULT is in the SAME atomic batch (built
        // by jury.buildAdjudicationBatch's NO_QUORUM path), and validation
        // runs before application — so dag.getTxsByTypeAndCtid would not
        // see the in-batch verdict tx. The user-filed appeal path keeps
        // the prereq check.
        if (d.appellant_tip_id === "SYSTEM_AUTO_ESCALATION") return { valid: true };
        if (d.appellant_tip_id) {
          const r = rules.canFileAppeal(dag, {
            ctid: d.ctid, appellant_tip_id: d.appellant_tip_id,
          }, { now });
          if (!r.valid) return { valid: false, error: r.error.message };
        }
        return { valid: true };
      }

      case TX_TYPES.REVOKE_VOLUNTARY:
      case TX_TYPES.REVOKE_VP:
      case TX_TYPES.REVOKE_DECEASED:
      case TX_TYPES.REVOKE_DEVICE: {
        if (d.issuing_vp_id) {
          const r = rules.canRevoke(dag, {
            tx_type: tx.tx_type, tip_id: d.tip_id, issuing_vp_id: d.issuing_vp_id,
          });
          if (!r.valid) return { valid: false, error: r.error.message };
        }
        return { valid: true };
      }

      case TX_TYPES.COMMITTEE_ROTATION: {
        // §4 + #34: full rotation validity — structural, monotonic, and
        // cryptographic (≥2f+1 sigs from previous committee) — through the
        // shared business-rules predicate. Same call shape as the bullshark
        // proposer (see step 6) so accept/reject decisions are identical.
        const r = rules.canCommitteeRotation(dag, d, { shake256, canonicalJson, mldsaVerify, commitRound });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      case TX_TYPES.PRESCAN_REVIEW_TRIGGERED: {
        // Content must exist + no duplicate open review per CTID. The
        // scheduler guards this when emitting, but consensus-replay must
        // enforce too — a malicious or buggy node emitting a second
        // trigger after another node already triggered is byzantine.
        if (!dag.getContent(d.ctid)) {
          return { valid: false, error: `Content not found: ${d.ctid}` };
        }
        const email = rules.canReviewContent(dag, { ctid: d.ctid }, { at_ms: _siteAt(now, certTimestamp) });
        if (!email.valid) return { valid: false, error: email.error.message };
        const existing = dag.getOpenPrescanReviewByCtid(d.ctid);
        if (existing && existing.review_id !== d.review_id) {
          return {
            valid: false,
            error: `Cannot trigger review: an open review already exists for ${d.ctid} (review_id=${existing.review_id})`,
          };
        }
        return { valid: true };
      }

      // Prescan-review reviewer-assigned + state-machine checks. GH #51
      // split: signature is verified by `_verifyTxSignature` via the
      // unified dispatcher; state-machine invariants (assigned-reviewer
      // match, review state, auto-recuse node-registration) live in the
      // schema's `verifyTx` so the same code runs at API time too.
      case TX_TYPES.PRESCAN_REVIEW_DISMISSED: {
        const r = prescanReviewDismissedSchema.verifyTx(tx, dag);
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }
      case TX_TYPES.PRESCAN_REVIEW_CONFIRMED: {
        if (d.auto && !_reviewCapActive(certTimestamp)) {
          return { valid: false, error: `auto review confirm for ${d.ctid} before the no-show cap activation` };
        }
        if (d.auto && _reviewCloseActive(certTimestamp)) {
          return { valid: false, error: `auto review confirm for ${d.ctid} after the review close activation` };
        }
        const email = rules.canReviewContent(dag, { ctid: _reviewCtid(d) }, { at_ms: _siteAt(now, certTimestamp) });
        if (!email.valid) return { valid: false, error: email.error.message };
        const r = prescanReviewConfirmedSchema.verifyTx(tx, dag);
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }
      case TX_TYPES.PRESCAN_REVIEW_RECUSED: {
        const r = prescanReviewRecusedSchema.verifyTx(tx, dag);
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }
      case TX_TYPES.PRESCAN_REVIEW_CLAIMED: {
        if (!_reviewCapActive(certTimestamp)) {
          return { valid: false, error: `review claim for ${d.review_id} before the review desk activation` };
        }
        const email = rules.canReviewContent(dag, { ctid: _reviewCtid(d) }, { at_ms: _siteAt(now, certTimestamp) });
        if (!email.valid) return { valid: false, error: email.error.message };
        const r = prescanReviewClaimedSchema.verifyTx(tx, dag, { nowMs: certTimestamp });
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.PRESCAN_REVIEW_CLOSED: {
        if (!_reviewCloseActive(certTimestamp)) {
          return { valid: false, error: `review close for ${d.ctid} before the review close activation` };
        }
        const email = rules.canReviewContent(dag, { ctid: d.ctid }, { at_ms: _siteAt(now, certTimestamp) });
        if (!email.valid) return { valid: false, error: email.error.message };
        const r = prescanReviewClosedSchema.verifyTx(tx, dag);
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.PRESCAN_COMPLETED: {
        const r = rules.canCompletePrescan(dag, { ctid: d.ctid, flagged: d.flagged, tier: d.tier }, { at_ms: _siteAt(now, certTimestamp) });
        return r.valid ? { valid: true } : { valid: false, error: r.error.message };
      }

      // GH #60 — key rotation + recovery state checks. Signature is
      // verified by the unified dispatcher (OLD key for KEY_ROTATED;
      // VP key for KEY_RECOVERY). These predicates enforce the
      // state-machine invariants (active identity, valid effective_at,
      // VP authorisation, rate limits).
      case TX_TYPES.KEY_ROTATED: {
        const r = keyRotatedSchema.verifyTx(tx, dag, { strict: _keyRetirementActive(certTimestamp) });
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }
      case TX_TYPES.KEY_RECOVERY: {
        const r = keyRecoverySchema.verifyTx(tx, dag);
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.INTEREST_REGISTERED: {
        // VP active + slug uniqueness + category enum + slug/label syntax.
        // First-wins dedup: if two VPs race to register the same slug, the
        // second one 409s here in canonical consensus order.
        const r = interestRegisteredSchema.verifyTx(tx, dag);
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      // Social account linking — schema enforces verifying-node active,
      // subject registered + unrevoked, no existing active link, and the
      // user's claim_signature attestation. Closes the gossip-bypass gap
      // for peer-submitted txs that never hit the API service's predicates.
      case TX_TYPES.LINK_PLATFORM: {
        const r = linkPlatformSchema.verifyTx(tx, dag);
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.UNLINK_PLATFORM: {
        const r = unlinkPlatformSchema.verifyTx(tx, dag);
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      // Org roster: activation-gated on the frozen tx.timestamp (new reject
      // rules fork a mixed fleet), then the schema's state machine.
      case TX_TYPES.ORG_MEMBER_INVITED: {
        const r = orgMemberInvitedSchema.verifyTx(tx, dag, _orgMemberOpts());
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.ORG_MEMBER_INVITE_CANCELLED: {
        const r = orgMemberInviteCancelledSchema.verifyTx(tx, dag, _orgMemberOpts());
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.ORG_MEMBER_ADDED: {
        const r = orgMemberAddedSchema.verifyTx(tx, dag, _orgMemberOpts());
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.ORG_MEMBER_REMOVED: {
        const r = orgMemberRemovedSchema.verifyTx(tx, dag, _orgMemberOpts());
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      // Judged at max(tx.timestamp, certificate time), so a backdated tx can
      // neither enter before activation nor skip the owner and rate checks.
      case TX_TYPES.SITE_SNAPSHOT: {
        const r = siteSnapshotSchema.verifyTx(tx, dag, { atMs: _siteAt(Number(tx.timestamp), certTimestamp) });
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.ORG_MEMBER_ROLES_CHANGED: {
        const r = orgMemberRolesChangedSchema.verifyTx(tx, dag, _orgMemberOpts());
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      case TX_TYPES.ORG_REGISTRY_ATTACHED: {
        const r = orgRegistryAttachedSchema.verifyTx(tx, dag, {
          atMs: certTimestamp > 0 ? certTimestamp : now,
          labIssuedOrgsActivationMs: config ? config.labIssuedOrgsActivationMs : undefined,
        });
        return r.ok ? { valid: true } : { valid: false, error: r.error };
      }

      default:
        return { valid: true };
    }
  }

  function _cosignatureContracts(tx) {
    const tt = tx.tx_type;
    const schema = SCHEMA_FOR_TX_TYPE[tt] ?? null;
    const source = schema && typeof schema.getCosignatureContract === "function"
      ? schema
      : (TX_SIGNATURE_REGISTRY[tt] && typeof TX_SIGNATURE_REGISTRY[tt].getCosignatureContract === "function"
        ? TX_SIGNATURE_REGISTRY[tt]
        : null);
    return source ? (source.getCosignatureContract(tx) || []) : [];
  }

  function _scoreCauseActive(certTimestamp) {
    const gate = config && Number.isFinite(config.scoreCauseCheckActivationMs)
      ? config.scoreCauseCheckActivationMs : SCORE_CAUSE_CHECK_ACTIVATION_MS;
    return certTimestamp > 0 && certTimestamp >= gate;
  }

  // Counts and logs a mismatch; returns the rejection detail.
  function _noteScoreCause(tx, res, round, certTimestamp, enforce) {
    const detail = `score change does not match its record (${res.code}${res.family ? `, ${res.family}` : ""})`;
    // Only rounds near the wall clock count toward the metric, so a fresh
    // node replaying history does not report old records as live.
    if (certTimestamp > 0 && Math.abs(nowMs() - certTimestamp) < 15 * 60_000) _metrics.score_cause_mismatches++;
    if (enforce) _metrics.score_cause_rejected++;
    _scoreCauseLogged++;
    if (_scoreCauseLogged <= 50 || _scoreCauseLogged % 500 === 0) {
      log.warn(`Round ${round}: ${enforce ? "rejected" : "noted"} SCORE_UPDATE ${tx.tx_id.slice(0, 16)} for ${tx.data?.tip_id}: ${detail}`);
    }
    return detail;
  }

  // A young score change whose (tip_id, ctid, reason) is not already taken.
  function _scoreMayWait(tx, certTimestamp, validated) {
    const d = tx.data || {};
    if (typeof d.related_tx_id !== "string" || !d.related_tx_id) return false;
    if (!Number.isFinite(tx.timestamp) || certTimestamp - tx.timestamp >= SCORE_CAUSE_WAIT_MS) return false;
    const same = (t) => t.data?.tip_id === d.tip_id && (t.data?.ctid || null) === (d.ctid || null) && t.data?.reason === d.reason;
    if (validated.some(t => t.tx_type === TX_TYPES.SCORE_UPDATE && same(t))) return false;
    return !dag.getTxsByType(TX_TYPES.SCORE_UPDATE).some(same);
  }

  function _checkScoreCause(tx, ctx, round, enforce, validated) {
    let res;
    try {
      res = _scoreCause.check(tx, ctx);
    } catch (err) {
      // A fault in the check itself never refuses a tx on one node alone.
      _metrics.score_cause_check_errors++;
      log.warn(`Round ${round}: score cause check failed for ${tx.tx_id.slice(0, 16)}: ${err.message}`);
      return { reject: false, pendingCauseId: null };
    }
    if (res.ok) return { reject: false, pendingCauseId: res.pendingCauseId || null };
    // Enforced, cause not seen anywhere yet, and still young: wait for it.
    if (enforce && res.code === "no_cause" && _scoreMayWait(tx, ctx.certTimestamp, validated)) {
      _metrics.score_cause_waiting++;
      return { reject: false, wait: true };
    }
    const detail = _noteScoreCause(tx, res, round, ctx.certTimestamp, enforce);
    return { reject: enforce, detail };
  }

  function _keyRetirementActive(certTimestamp) {
    const gate = config && Number.isFinite(config.keyRetirementActivationMs) ? config.keyRetirementActivationMs : KEY_RETIREMENT_ACTIVATION_MS;
    return certTimestamp > 0 && certTimestamp >= gate;
  }

  function _reviewCapActive(certTimestamp) {
    const gate = config && Number.isFinite(config.prescanReviewCapActivationMs) ? config.prescanReviewCapActivationMs : PRESCAN_REVIEW_CAP.ACTIVATION_MS;
    return certTimestamp > 0 && certTimestamp >= gate;
  }

  function _reviewCloseActive(certTimestamp) {
    const gate = config && Number.isFinite(config.prescanReviewCloseActivationMs) ? config.prescanReviewCloseActivationMs : PRESCAN_REVIEW_CAP.CLOSE_ACTIVATION_MS;
    return certTimestamp > 0 && certTimestamp >= gate;
  }

  function _orgMemberOpts() {
    return {
      activationMs: config ? config.orgMembersActivationMs : undefined,
      rolesChangeActivationMs: config ? config.orgMemberRolesChangeActivationMs : undefined,
    };
  }

  // Quorum rule: record this node's attestation; the binding (or its renewal)
  // applies once ceil(2n/3) of the committee have attested the same claim.
  // `at` is the certificate time, so the window cannot be stretched by a node.
  function _applyAttestation(tx, at, round) {
    const d = tx.data;
    dag.saveDomainAttestation({
      domain: d.domain, node_id: d.node_id, tip_id: d.tip_id, claimed_at: d.claimed_at,
      claimed_method: d.claimed_method, verified_at: d.verified_at, tx_id: tx.tx_id,
    });
    const q = bindDomainSchema.attestationQuorum(dag, d, at, round);
    const current = dag.getDomainBinding(d.domain);
    const appliedThisWindow = current && current.binding_state === "verified" && current.tip_id === d.tip_id
      && Number(current.claimed_at) === Number(d.claimed_at) && current.verified_at >= at - DOMAIN_QUORUM.WINDOW_MS;
    if (q.have < q.need) {
      if (coAttest) {
        try { coAttest.enqueue(tx.tx_id); } catch (err) { log.warn(`co-attest enqueue failed for ${d.domain}: ${err.message}`); }
      }
      return;
    }
    if (appliedThisWindow) return;
    // Expiry runs from the oldest check that made the quorum.
    const verifiedAt = Math.min(...q.rows.map(r => r.verified_at));
    const claimCosig = Array.isArray(d.cosignatures)
      ? d.cosignatures.find(c => c && c.signer_kind === "subject" && c.signer_ref === d.tip_id)
      : null;
    dag.saveDomainBinding({
      domain: d.domain,
      tip_id: d.tip_id,
      binding_state: d.binding_state,
      method: d.method,
      claimed_at: d.claimed_at,
      verified_at: verifiedAt,
      expires_at: verifiedAt + DOMAIN_HEALTHY_EXPIRY_MS,
      consecutive_failures: 0,
      node_id: d.node_id,
      claim_signature: claimCosig ? claimCosig.signature : null,
      binding_signature: tx.signature,
      tx_id: tx.tx_id,
    });
    if (typeof dag.deletePendingDomainClaim === "function") dag.deletePendingDomainClaim(d.domain);
  }

  /**
   * Apply derived state updates for a committed transaction.
   * Handles all tx types — identity, content, dispute, jury, appeal, revocation, governance.
   */
  function _applyDerivedState(tx, _committedCertTimestamp = 0, round = 0) {
    const d = tx.data || {};

    switch (tx.tx_type) {

      // ── Identity ──────────────────────────────────────────────────────
      case TX_TYPES.REGISTER_IDENTITY:
        if (d.dedup_hash && !dag.hasDedupHash(d.dedup_hash)) {
          // Unix seconds derived from the tx timestamp (deterministic across nodes).
          // tip_id denormalized so /v1/identity/by-dedup-hash is a single read.
          dag.addDedupHash(d.dedup_hash, Math.floor(tx.timestamp / 1000), d.tip_id);
        }
        if (d.tip_id && !dag.getIdentity(d.tip_id)) {
          // GH #60: public_key + algorithm auto-route to entity_keys via
          // saveIdentity (DID-style single source of truth — the keys
          // table holds every key across all time, identities holds
          // mutable non-cryptographic attributes only). root_public_key
          // dropped (orphaned scaffold; never wired in any service).
          dag.saveIdentity({
            tip_id: d.tip_id,
            region: d.region || "US",
            public_key: d.public_key || "",
            algorithm: d.algorithm || "ml-dsa-65",
            vp_id: d.vp_id || "",
            verification_tier: d.verification_tier || "T1",
            tip_id_type: d.tip_id_type || "personal",
            founding: d.founding || false,
            status: "active",
            registered_at: tx.timestamp,
            tx_id: tx.tx_id,
            creator_name: d.creator_name || null,
            org_type: d.org_type || null,
            biometric_commit: d.biometric_commit || null,
            org_id_basis: d.org_id_basis || null,
          });
        }
        // Score effect (initial score for new identity) is applied in
        // the unified `_applyScoreEffect(tx)` pass below — single source
        // of truth shared with computeScore replay (#38).
        break;

      case TX_TYPES.UPDATE_PROFILE: {
        // Sparse merge — only fields present on tx.data update the
        // identity row; missing fields preserve previous value. Schema
        // module enforces strict field set + types in verifyTx, so by
        // the time we reach here d.<known_field> is guaranteed to be
        // a boolean / declared type when present.
        const current = dag.getIdentity(d.tip_id);
        if (current) {
          const merged = { ...current };
          for (const field of updateProfileSchema.KNOWN_FIELD_NAMES) {
            if (d[field] !== undefined) merged[field] = d[field];
          }
          dag.saveIdentity(merged);
        }
        break;
      }

      case TX_TYPES.PRESCAN_REVIEW_TRIGGERED: {
        // Scheduler-emitted; signature already validated. Create the
        // prescan_reviews row with state=triggered + reviewer assignment,
        // and flip content.status REGISTERED → PENDING_REVIEW (amber
        // badge goes live now, not at registration). Idempotent: if a
        // review already exists for this review_id, savePrescanReview
        // replaces it; updateContentStatus is a no-op when status is
        // already PENDING_REVIEW.
        dag.savePrescanReview({
          review_id: d.review_id,
          ctid: d.ctid,
          creator_tip_id: d.creator_tip_id,
          assigned_reviewer: d.assigned_reviewer_tip_id,
          triggered_at_round: d.triggered_at_round,
          triggered_at_ms: _committedCertTimestamp || null,
          state: PRESCAN_REVIEW_STATES.TRIGGERED,
        });
        if (dag.getContent(d.ctid)) {
          dag.updateContentStatus(d.ctid, CONTENT_STATUS.PENDING_REVIEW);
        }
        break;
      }

      case TX_TYPES.PRESCAN_COMPLETED: {
        // Worker-emitted (assigned API node or failover leader) once the
        // classifier returns. Persist the verdict onto the content row
        // and flip status PENDING_PRESCAN → REGISTERED/PENDING_REVIEW.
        //
        // First-wins dedup: if PRESCAN_COMPLETED already applied for
        // this ctid (race between original assignee + failover leader),
        // skip — the chronologically-first tx_id wins per consensus
        // ordering.
        const existing = dag.getContent(d.ctid);
        if (!existing) {
          // REGISTER_CONTENT hasn't applied yet (network reordering).
          // Defer by no-op; the failover trigger will re-emit when it
          // sees this ctid stuck in pending past takeover_after_ms.
          break;
        }
        if (existing.prescan_status === "completed") {
          // Already settled; honour first-wins.
          break;
        }
        // Degraded verdicts must not flag content — even if tier is
        // HIGH/CRITICAL, signal quality is too low to act on. See
        // ASYNC_PRESCAN_ARCHITECTURE.md § Degraded handling.
        const shouldFlag = !!d.flagged && !d.overall_degraded;
        // Status always flips PENDING_PRESCAN → REGISTERED on completion.
        // PENDING_REVIEW happens later via PRESCAN_REVIEW_TRIGGERED after
        // the 48h grace window (CONTENT_GRACE.FLAGGED_MS) — see comment at
        // the PRESCAN_REVIEW_TRIGGERED apply: "amber badge goes live now,
        // not at registration". Without this, flagged content would skip
        // the grace window entirely and the trigger's getContentsNeedingReview
        // (which gates on status=REGISTERED) would never fire.
        dag.saveContent({
          ...existing,
          prescan_flagged: shouldFlag ? 1 : 0,
          prescan_probability: d.probability,
          prescan_tier: d.tier,
          prescan_status: "completed",
          prescan_completed_at: d.completed_at,
          prescan_content_type: d.content_type,
          prescan_overall_degraded: d.overall_degraded ? 1 : 0,
          status: CONTENT_STATUS.REGISTERED,
        });
        break;
      }

      case TX_TYPES.PRESCAN_REVIEW_DISMISSED: {
        // Reviewer said "AI's flag was wrong". Close the review and
        // restore content.status to REGISTERED — green badge comes back,
        // no public dispute, no penalty. Schema module enforced that the
        // review is in state=triggered and assigned to this reviewer.
        const review = dag.getPrescanReview(d.review_id);
        if (review) {
          dag.savePrescanReview({
            ...review,
            state: PRESCAN_REVIEW_STATES.CLOSED_DISMISSED,
            decided_at_round: round,
            decision_note: d.decision_note || null,
          });
          if (dag.getContent(review.ctid)) {
            dag.updateContentStatus(review.ctid, CONTENT_STATUS.REGISTERED);
          }
        }
        break;
      }

      case TX_TYPES.PRESCAN_REVIEW_RECUSED: {
        // Reviewer bowed out of the case. Close the review with
        // state=RECUSED and flip content.status back to REGISTERED so
        // the prescan-review-trigger re-picks-up this content on the
        // next round and emits a fresh PRESCAN_REVIEW_TRIGGERED with
        // a new assignment. The original assigned_reviewer stays on
        // the row for audit; getOpenPrescanReviewByCtid won't return
        // it (RECUSED is a closed state), so the trigger's "no open
        // review" predicate passes.
        const review = dag.getPrescanReview(d.review_id);
        if (review) {
          dag.savePrescanReview({
            ...review,
            state: PRESCAN_REVIEW_STATES.RECUSED,
            decided_at_round: round,
            decision_note: d.recusal_reason || null,
          });
          if (dag.getContent(review.ctid)) {
            dag.updateContentStatus(review.ctid, CONTENT_STATUS.REGISTERED);
          }
        }
        break;
      }

      case TX_TYPES.PRESCAN_REVIEW_CLAIMED: {
        // A desk member took the case: open the claimer's slot, its SLA clock
        // starting now (the auto-recuse keys off triggered_at_ms). A takeover
        // also closes the open slot without a no-show; a pickup flips the
        // waiting post to PENDING_REVIEW as a trigger would.
        if (!d.review_id) {
          const content = dag.getContent(d.ctid);
          if (content) {
            dag.savePrescanReview({
              review_id: _deriveClaimReviewId(d.ctid, round),
              ctid: d.ctid,
              creator_tip_id: content.author_tip_id,
              assigned_reviewer: d.reviewer_tip_id,
              triggered_at_round: round,
              triggered_at_ms: _committedCertTimestamp || null,
              state: PRESCAN_REVIEW_STATES.TRIGGERED,
            });
            dag.updateContentStatus(d.ctid, CONTENT_STATUS.PENDING_REVIEW);
          }
          break;
        }
        const review = dag.getPrescanReview(d.review_id);
        if (review) {
          dag.savePrescanReview({
            ...review,
            state: PRESCAN_REVIEW_STATES.CLAIMED_OVER,
            decided_at_round: round,
          });
          dag.savePrescanReview({
            review_id: _deriveClaimReviewId(review.ctid, round),
            ctid: review.ctid,
            creator_tip_id: review.creator_tip_id,
            assigned_reviewer: d.reviewer_tip_id,
            triggered_at_round: round,
            triggered_at_ms: _committedCertTimestamp || null,
            state: PRESCAN_REVIEW_STATES.TRIGGERED,
          });
        }
        break;
      }

      case TX_TYPES.PRESCAN_REVIEW_CLOSED: {
        // No reviewer decided: close any cap slot still confirmed, record the
        // close under its ctid-derived id, and the post is registered again.
        for (const r of dag.getPrescanReviewsByCtid(d.ctid) || []) {
          if (r.state === PRESCAN_REVIEW_STATES.CONFIRMED && prescanReviewClosedSchema.isCapSlot(r)) {
            dag.savePrescanReview({ ...r, state: PRESCAN_REVIEW_STATES.CLOSED_NO_DECISION, decided_at_round: round });
          }
        }
        dag.savePrescanReview({
          review_id: d.review_id,
          ctid: d.ctid,
          creator_tip_id: d.creator_tip_id,
          assigned_reviewer: null,
          triggered_at_round: round,
          triggered_at_ms: _committedCertTimestamp || null,
          state: PRESCAN_REVIEW_STATES.CLOSED_NO_DECISION,
          decided_at_round: round,
          decision_note: PRESCAN_REVIEW_CAP.AUTO_DECISION_NOTE,
        });
        const content = dag.getContent(d.ctid);
        if (content && (content.status === CONTENT_STATUS.PENDING_REVIEW || content.status === CONTENT_STATUS.DISPUTED)) {
          dag.updateContentStatus(d.ctid, CONTENT_STATUS.REGISTERED);
        }
        break;
      }

      case TX_TYPES.PRESCAN_REVIEW_CONFIRMED: {
        // Reviewer said "AI's flag was right". Transition to state=confirmed
        // + record suggested_origin + start the creator's 24h decision
        // window. confirmed_at_ms uses cert.ts so the auto-escalation
        // trigger can compute the window deterministically across nodes.
        // content.status stays PENDING_REVIEW — the creator is now deciding
        // accept-private (Option 1) vs auto-escalation at h=R+24 (Option 2).
        if (d.auto) {
          // No-show cap: the node opens the creator's window itself, in a
          // fresh review slot with no reviewer, and the content goes back
          // to PENDING_REVIEW so verification stays blocked meanwhile.
          dag.savePrescanReview({
            review_id: d.review_id,
            ctid: d.ctid,
            creator_tip_id: d.creator_tip_id,
            assigned_reviewer: null,
            triggered_at_round: d.triggered_at_round ?? round,
            triggered_at_ms: _committedCertTimestamp || null,
            state: PRESCAN_REVIEW_STATES.CONFIRMED,
            decided_at_round: round,
            confirmed_at_round: round,
            confirmed_at_ms: _committedCertTimestamp || null,
            decision_note: d.decision_note || PRESCAN_REVIEW_CAP.AUTO_DECISION_NOTE,
            suggested_origin: d.suggested_origin,
          });
          const content = dag.getContent(d.ctid);
          if (content && content.status === CONTENT_STATUS.REGISTERED) {
            dag.updateContentStatus(d.ctid, CONTENT_STATUS.PENDING_REVIEW);
          }
          break;
        }
        const review = dag.getPrescanReview(d.review_id);
        if (review) {
          dag.savePrescanReview({
            ...review,
            state: PRESCAN_REVIEW_STATES.CONFIRMED,
            decided_at_round: round,
            confirmed_at_round: round,
            confirmed_at_ms: _committedCertTimestamp || null,
            decision_note: d.decision_note || null,
            suggested_origin: d.suggested_origin,
          });
        }
        break;
      }

      // ── Content ───────────────────────────────────────────────────────
      case TX_TYPES.REGISTER_CONTENT:
        if (d.ctid && !dag.getContent(d.ctid)) {
          // author_tip_id = primary byline (authors[0].tip_id). In
          // self-attribution mode the signer IS the primary byline so
          // this equals signer_tip_id; in employed / hosted modes the
          // signer is the publisher and the byline is a separate human.
          // Fall back to signer_tip_id only if authors[] is missing.
          const primaryByline = Array.isArray(d.authors) && d.authors[0] && d.authors[0].tip_id
            ? d.authors[0].tip_id
            : d.signer_tip_id;
          dag.saveContent({
            ctid: d.ctid,
            origin_code: d.origin_code,
            content_hash: d.content_hash,
            author_tip_id: primaryByline,
            signer_tip_id: d.signer_tip_id,
            authors: Array.isArray(d.authors) ? d.authors : [],
            attribution_mode: d.attribution_mode || "self",
            extras: (d.extras && typeof d.extras === "object" && !Array.isArray(d.extras)) ? d.extras : {},
            cna_version: d.cna_version,
            // Async-prescan: when REGISTER_CONTENT carries
            // prescan_status='pending' the row lands as PENDING_PRESCAN
            // and waits for PRESCAN_COMPLETED to flip it to
            // REGISTERED/PENDING_REVIEW. Legacy (sync-prescan) txs that
            // didn't carry the field default to "completed", preserving
            // pre-async behaviour where the row is immediately usable.
            status: d.prescan_status === "pending"
              ? CONTENT_STATUS.PENDING_PRESCAN
              : CONTENT_STATUS.REGISTERED,
            prescan_flagged: !!d.prescan_flagged,
            prescan_probability: typeof d.prescan_probability === "number" ? d.prescan_probability : 0,
            prescan_tier: d.prescan_tier || "low",
            prescan_status: d.prescan_status || "completed",
            prescan_assigned_node_id: d.prescan_assigned_node_id || null,
            content_type_hint: d.content_type_hint || null,
            override: !!d.override,
            registered_at: tx.timestamp,
            tx_id: tx.tx_id,
            registered_urls: Array.isArray(d.registered_urls) ? d.registered_urls : [],
            // Signed parent context; stored here (not only on the API path) so
            // a replaying node's read model matches the receiving node's.
            parent_url: d.parent_url || null,
            // M3 — media refs + canonical hash. Not signed individually:
            // content_hash binds them via CNA-MIX-1 (mch + textHash).
            media: Array.isArray(d.media) ? d.media : [],
            media_canonical_hash: typeof d.media_canonical_hash === "string" ? d.media_canonical_hash : null,
          });
          _applyUrlTakeovers(tx, _committedCertTimestamp);
          // Read cache for "registered again" Inbox items; not consensus state,
          // so it must never stop a commit.
          try { noteRegistration(dag, d); } catch (e) { log.warn(`registered-again cache: ${e.message}`); }
        }
        break;

      case TX_TYPES.UPDATE_ORIGIN:
        if (d.ctid && d.new_origin_code) {
          dag.updateContentOrigin(d.ctid, d.new_origin_code, CONTENT_STATUS.REGISTERED);
          // Closing an open review by UPDATE_ORIGIN branches on the
          // review's state at apply time:
          //   - TRIGGERED → CLOSED_SELF_CORRECT (creator beat the
          //     reviewer; reviewer's call was never made).
          //   - CONFIRMED → CLOSED_ACCEPTED_PRIVATE (creator agreed
          //     with the reviewer's finding inside the 24h
          //     accept-private window; reviewer's call counts as
          //     correct for accuracy purposes).
          // Single source of truth: commit-handler decides, route
          // handlers don't need a per-endpoint flag.
          const openReview = dag.getOpenPrescanReviewByCtid(d.ctid);
          if (openReview) {
            const closedState = openReview.state === PRESCAN_REVIEW_STATES.CONFIRMED
              ? PRESCAN_REVIEW_STATES.CLOSED_ACCEPTED_PRIVATE
              : PRESCAN_REVIEW_STATES.CLOSED_SELF_CORRECT;
            dag.savePrescanReview({
              ...openReview,
              state: closedState,
              decided_at_round: round,
            });
          }
        }
        break;

      case TX_TYPES.UPDATE_REGISTERED_URLS:
        if (d.ctid && Array.isArray(d.registered_urls)) {
          dag.updateContentUrls(d.ctid, d.registered_urls);
          _applyUrlTakeovers(tx, _committedCertTimestamp);
        }
        break;

      case TX_TYPES.CONTENT_RETRACTED:
        if (d.ctid) {
          dag.updateContentStatus(d.ctid, CONTENT_STATUS.RETRACTED);
        }
        // Author retraction penalty rides on the paired SCORE_UPDATE tx
        // submitted by content-service.retract; applyScoreEffect's
        // CONTENT_RETRACTED case is a no-op.
        break;

      // ── Domain binding (org-only) ────────────────────────────────────
      // BIND_DOMAIN is node-attested. The node's attestation lives at
      // tx.signature (verified by the unified dispatcher). The user's
      // prior REGISTER_DOMAIN claim sig rides as a cosignature on
      // tx.data.cosignatures (verified by bind-domain schema verifyTx).
      // Apply the canonical row to domain_bindings; commit-handler is
      // the sole writer so the table stays deterministic and
      // participates in state_merkle_root. The off-chain `evidence`
      // blob is NOT persisted on the binding row — it lives on tx.data
      // for audit replay only.
      case TX_TYPES.BIND_DOMAIN:
        if (d.domain && d.tip_id && domainQuorumOn(_siteAt(Number(tx.timestamp), _committedCertTimestamp))) {
          _applyAttestation(tx, _committedCertTimestamp > 0 ? _committedCertTimestamp : _siteAt(Number(tx.timestamp), 0), round);
        } else if (d.domain && d.tip_id) {
          // expires_at + consecutive_failures are v2 renewal prep slots
          // (adaptive-expiry RENEW_DOMAIN, deferred). Set deterministically
          // from verified_at — every replicating node computes the same
          // value, so the column stays merkle-consistent across nodes.
          const verifiedMs = d.verified_at;
          const expiresAt = Number.isFinite(verifiedMs)
            ? verifiedMs + DOMAIN_HEALTHY_EXPIRY_MS
            : null;
          // Extract the user's claim sig from the cosignatures entry
          // (signer_kind=subject, signer_ref=tip_id). Stored verbatim on
          // the derived row so reverse-lookup callers get the same flat
          // shape as before.
          const claimCosig = Array.isArray(d.cosignatures)
            ? d.cosignatures.find(c => c && c.signer_kind === "subject" && c.signer_ref === d.tip_id)
            : null;
          dag.saveDomainBinding({
            domain: d.domain,
            tip_id: d.tip_id,
            binding_state: d.binding_state,
            method: d.method,
            claimed_at: d.claimed_at,
            verified_at: d.verified_at,
            expires_at: expiresAt,
            consecutive_failures: 0,
            node_id: d.node_id,
            claim_signature: claimCosig ? claimCosig.signature : null,
            binding_signature: tx.signature,
            tx_id: tx.tx_id,
          });
          // Drop the pending claim on whichever node was holding it.
          // Safe no-op on other nodes (delete-by-key, no-op if absent).
          if (typeof dag.deletePendingDomainClaim === "function") {
            dag.deletePendingDomainClaim(d.domain);
          }
        }
        break;

      // The row stays as revoked: a later bind is judged against it (claimAfterRelease).
      case TX_TYPES.UNBIND_DOMAIN:
        if (d.domain) {
          const existing = dag.getDomainBinding(d.domain);
          if (existing) {
            dag.saveDomainBinding({ ...existing, binding_state: "revoked" });
          }
        }
        break;

      // ── Social account linking / unlinking ───────────────────────────
      case TX_TYPES.LINK_PLATFORM: {
        if (d.tip_id && d.platform) {
          // Signatures live on the tx envelope (tx.signature = node body
          // sig; tx.data.cosignatures[] = user claim sig). The row stores
          // only display state + tx_id so verifiers can join back.
          dag.savePlatformLink({
            id: `${d.tip_id}::${d.platform}`,
            tip_id: d.tip_id,
            platform: d.platform,
            handle: d.handle ?? null,
            profile_url: d.profile_url,
            status: "active",
            linked_at: d.claimed_at,
            verified_at: d.verified_at,
            unlinked_at: null,
            unlink_tx_id: null,
            node_id: d.node_id,
            tx_id: tx.tx_id,
          });
        }
        break;
      }

      case TX_TYPES.UNLINK_PLATFORM: {
        if (d.tip_id && d.platform) {
          // SUBJECT-signed: the canonical body has no unlinked_at field
          // (only claimed_at, platform, tip_id). tx.timestamp is the
          // user-signed envelope time — use it as the on-chain unlink
          // moment so platform_links carries a deterministic value.
          dag.updatePlatformLinkStatus(d.tip_id, d.platform, {
            status: "unlinked",
            unlinked_at: tx.timestamp,
            unlink_tx_id: tx.tx_id,
          });
        }
        break;
      }

      // ── Organization roster ──────────────────────────────────────────
      // Timestamps come from the tx envelope, never the client's claim
      // fields, so every node writes the same row.
      case TX_TYPES.ORG_MEMBER_INVITED: {
        dag.saveOrgMember({
          invite_tx_id: tx.tx_id,
          org_tip_id: d.org_tip_id,
          member_tip_id: d.member_tip_id,
          role: d.role,
          // Only from activation, on the frozen tx.timestamp; before it the
          // field is ignored, exactly as on a node without this code.
          extra_roles: orgRoster.extraRolesOpen(tx.timestamp) && Array.isArray(d.extra_roles)
            ? orgRoster.encodeExtraRoles(d.extra_roles) : null,
          status: ORG_MEMBER_STATUS.INVITED,
          invited_at: tx.timestamp,
          invited_claim: d.invited_at,
          accepted_at: null, add_tx_id: null,
          removed_at: null, remove_tx_id: null, removed_by: null,
        });
        break;
      }

      case TX_TYPES.ORG_MEMBER_INVITE_CANCELLED: {
        const row = dag.getOrgMember(d.invite_tx_id);
        if (row) {
          dag.saveOrgMember({
            ...row, status: ORG_MEMBER_STATUS.CANCELLED,
            removed_at: tx.timestamp, remove_tx_id: tx.tx_id, removed_by: d.signer_tip_id,
          });
        }
        break;
      }

      case TX_TYPES.ORG_MEMBER_ADDED: {
        const row = dag.getOrgMember(d.invite_tx_id);
        if (row) {
          dag.saveOrgMember({
            ...row, status: ORG_MEMBER_STATUS.ACTIVE,
            accepted_at: tx.timestamp, add_tx_id: tx.tx_id,
          });
        }
        break;
      }

      // registered_at is max(tx time, certificate time): the same on every node, and a
      // proposer's backdated tx.timestamp cannot shorten SITE_SNAPSHOT.MIN_INTERVAL_MS.
      case TX_TYPES.SITE_SNAPSHOT:
        dag.saveSiteSnapshot({
          tx_id: tx.tx_id,
          domain: d.domain,
          seq: d.seq,
          prev_snapshot_tx: d.prev_snapshot_tx ?? null,
          root: d.root,
          page_count: d.page_count,
          template_hash: d.template_hash,
          profile: d.profile,
          wacz_hash: d.wacz_hash ?? null,
          pack_hash: d.pack_hash,
          ai_signals_hash: d.ai_signals_hash ?? null,
          origin_code: d.origin_code ?? null,
          captured_at: d.captured_at,
          signer_tip_id: d.signer_tip_id,
          witness_vp_id: d.witness_vp_id ?? null,
          visibility: d.visibility ?? null,
          registered_at: _siteAt(Number(tx.timestamp), _committedCertTimestamp),
        });
        // Off-DAG pack ingest runs later and never touches consensus.
        if (siteIngest) {
          try { siteIngest.enqueue(tx.tx_id); } catch (err) { log.warn(`site ingest enqueue failed for ${tx.tx_id.slice(0, 16)}: ${err.message}`); }
        }
        break;

      case TX_TYPES.ORG_MEMBER_REMOVED: {
        const row = dag.getOrgMemberByAddTxId(d.add_tx_id);
        if (row) {
          dag.saveOrgMember({
            ...row, status: ORG_MEMBER_STATUS.REMOVED,
            removed_at: tx.timestamp, remove_tx_id: tx.tx_id, removed_by: d.signer_tip_id,
          });
        }
        break;
      }

      case TX_TYPES.ORG_MEMBER_ROLES_CHANGED: {
        const row = dag.getOrgMemberByAddTxId(d.add_tx_id);
        if (row) {
          dag.saveOrgMember({
            ...row,
            role: d.role,
            extra_roles: Array.isArray(d.extra_roles) && d.extra_roles.length
              ? orgRoster.encodeExtraRoles(d.extra_roles) : null,
            roles_claim: d.changed_at,
          });
        }
        break;
      }

      case TX_TYPES.ORG_REGISTRY_ATTACHED: {
        if (d.dedup_hash && !dag.hasDedupHash(d.dedup_hash)) {
          dag.addDedupHash(d.dedup_hash, Math.floor(tx.timestamp / 1000), d.tip_id);
        }
        const org = dag.getIdentity(d.tip_id);
        if (org) {
          // tx_id stays the REGISTER_IDENTITY id (hashed, and key recovery finds the
          // first hash through it). Keys are dropped so entity_keys is not rewritten.
          const { public_key, algorithm, ...attrs } = org;
          dag.saveIdentity({ ...attrs, org_id_basis: ORG_ID_BASIS.REGISTRY });
        }
        break;
      }

      // ── Verification ──────────────────────────────────────────────────
      case TX_TYPES.CONTENT_VERIFIED:
        // Score effect handled by scoring.computeScore() replay (reads weighted_delta from tx.data)
        // Update content status: registered → verified on first verification
        if (d.ctid) {
          const content = dag.getContent(d.ctid);
          if (content && content.status === CONTENT_STATUS.REGISTERED) {
            dag.updateContentStatus(d.ctid, CONTENT_STATUS.VERIFIED);
          }
          // Read-model counter (unhashed): distinct verifiers, already deduped in _dedupCheck.
          dag.incrementContentCounter(d.ctid, "verification_count");
        }
        break;

      // ── Dispute ───────────────────────────────────────────────────────
      case TX_TYPES.CONTENT_DISPUTED:
        if (d.ctid) {
          dag.updateContentStatus(d.ctid, CONTENT_STATUS.DISPUTED);
          // Read-model counter (unhashed): one dispute per ctid per batch via _dedupCheck.
          dag.incrementContentCounter(d.ctid, "dispute_count");
          // Phase 2.5: if this dispute lands while a review is in
          // state=confirmed (the creator's 24h decision window), the
          // review is now resolved by auto-escalation. Flip its state
          // so the trigger module won't re-escalate next round.
          // Applies to both auto-cascade (h=R+24 system) and
          // user-initiated disputes that arrive during the window.
          const openReview = dag.getOpenPrescanReviewByCtid(d.ctid);
          if (openReview && openReview.state === PRESCAN_REVIEW_STATES.CONFIRMED) {
            dag.savePrescanReview({
              ...openReview,
              state: PRESCAN_REVIEW_STATES.ESCALATED_TO_DISPUTE,
              decided_at_round: round,
            });
          }
        }
        break;

      // ── Adjudication ──────────────────────────────────────────────────
      case TX_TYPES.ADJUDICATION_RESULT:
        if (d.ctid) {
          if (d.verdict === VERDICT.DISMISSED || d.verdict === VERDICT.CONSERVATIVE_LABEL) {
            dag.updateContentStatus(d.ctid, _postResolutionStatus(d.pre_dispute_status));
          } else if (d.verdict === VERDICT.UPHELD && d.confirmed_origin) {
            dag.updateContentOrigin(d.ctid, d.confirmed_origin, CONTENT_STATUS.VERIFIED);
          } else if (d.verdict === VERDICT.NO_QUORUM && d.terminal) {
            // Terminal NO_QUORUM: no Stage-3 expert panel could be formed,
            // so the case is undecidable and there will be no APPEAL_RESULT.
            // Restore the content to its pre-dispute status (it keeps its
            // declared label, benefit of the doubt) instead of leaving it
            // parked awaiting an appeal that never comes. A non-terminal
            // NO_QUORUM escalates and is finalised by its APPEAL_RESULT, so
            // we deliberately do nothing for it here.
            dag.updateContentStatus(d.ctid, _postResolutionStatus(d.pre_dispute_status));
          }
        }
        // Author-penalty side-effects (juror bonuses, no-show penalties,
        // disputer outcome) ride on the SCORE_UPDATE txs in the same batch
        // produced by `jury.buildAdjudicationBatch`. Author penalty itself
        // is applied via computeScore replay reading author_score_delta.
        break;

      case TX_TYPES.APPEAL_RESULT:
        if (d.ctid) {
          // #15 — appeal content-state effects extracted from jury.js
          // (which used to mutate dag directly). Carries enough state in
          // tx.data to be deterministic across all nodes.
          if (d.overturned) {
            if (d.stage2_verdict === VERDICT.UPHELD && d.declared_origin) {
              // Stage 2 said UPHELD; experts say DISMISSED → restore original
              // origin + pre-dispute status.
              dag.updateContentOrigin(d.ctid, d.declared_origin, _postResolutionStatus(d.pre_dispute_status));
            } else if (d.stage2_verdict === VERDICT.DISMISSED && d.confirmed_origin) {
              // Stage 2 said DISMISSED; experts say UPHELD → set verified
              // with the experts' confirmed origin.
              dag.updateContentOrigin(d.ctid, d.confirmed_origin, CONTENT_STATUS.VERIFIED);
            }
          } else {
            // Appeal confirmed Stage 2.
            if (d.verdict === VERDICT.UPHELD && d.confirmed_origin) {
              dag.updateContentOrigin(d.ctid, d.confirmed_origin, CONTENT_STATUS.VERIFIED);
            } else if (d.verdict === VERDICT.DISMISSED) {
              dag.updateContentStatus(d.ctid, _postResolutionStatus(d.pre_dispute_status));
            }
          }
        }
        // Score-effects for appellant/disputer/experts/author-reversal are
        // emitted as SCORE_UPDATE txs in the same batch by
        // `jury.buildAppealBatch`, and applied by the SCORE_UPDATE case
        // below. Stage-2 adjudication offense reversal (offense_count--)
        // is handled by computeScore on replay (reads `overturned` flag).
        break;

      // ── Revocations ───────────────────────────────────────────────────
      case TX_TYPES.REVOKE_VOLUNTARY:
      case TX_TYPES.REVOKE_VP:
      case TX_TYPES.REVOKE_DECEASED:
      case TX_TYPES.REVOKE_DEVICE:
        if (d.tip_id && !dag.isRevoked(d.tip_id)) {
          dag.addRevocation(d.tip_id, tx.tx_type, tx.timestamp, tx.tx_id);
        }
        break;

      // ── Governance ────────────────────────────────────────────────────
      // GH #60: public_key + algorithm auto-route to entity_keys via
      // saveVP / saveNode. tx_id is passed (accepted-but-ignored by
      // the main row, used by the auto-router as entity_keys.source_tx_id
      // so the key history can be traced back to the registration tx).
      case TX_TYPES.VP_REGISTERED:
        if (d.vp_id && !dag.getVP(d.vp_id)) {
          dag.saveVP({
            vp_id: d.vp_id,
            name: d.name || "",
            jurisdiction: d.jurisdiction || "US",
            jurisdiction_tier: d.jurisdiction_tier || "green",
            public_key: d.public_key || "",
            algorithm: d.algorithm || "ml-dsa-65",
            status: "active",
            registered_at: tx.timestamp,
            tx_id: tx.tx_id,
          });
        }
        break;

      case TX_TYPES.NODE_REGISTERED:
        if (d.node_id && !dag.getNode(d.node_id)) {
          dag.saveNode({
            node_id: d.node_id,
            name: d.name || "",
            public_key: d.public_key || "",
            algorithm: d.algorithm || "ml-dsa-65",
            api_endpoint: typeof d.api_endpoint === "string" ? d.api_endpoint : null,
            operated_by: typeof d.operated_by === "string" ? d.operated_by : null,
            status: "active",
            registered_at: tx.timestamp,
            tx_id: tx.tx_id,
          });
        }
        break;

      case TX_TYPES.NODE_ENDPOINT_UPDATED:
        if (d.node_id && dag.getNode(d.node_id)) {
          dag.updateNodeEndpoint(
            d.node_id,
            typeof d.api_endpoint === "string" ? d.api_endpoint : null,
            tx.timestamp,
          );
        }
        break;

      // Interest taxonomy extension. Slug uniqueness already enforced by
      // schemas/interest-registered.verifyTx in _statefulCheck — by the
      // time we land here, the slug is guaranteed new. saveInterest is
      // INSERT OR REPLACE / merge so a duplicate replay is a no-op.
      case TX_TYPES.INTEREST_REGISTERED:
        if (d.slug && d.label && d.category && d.approving_vp_id) {
          dag.saveInterest({
            slug: d.slug,
            label: d.label,
            category: d.category,
            registered_at: tx.timestamp,
            registered_by_vp_id: d.approving_vp_id,
            tx_id: tx.tx_id,
          });
        }
        break;

      // SCORE_UPDATE has no derived state beyond the score itself; the
      // row write lands via the unified `_applyScoreEffect(tx)` pass
      // below. First-wins dedup (tip_id + ctid + reason) gates upstream
      // in `_validateBusinessRules`.
      case TX_TYPES.SCORE_UPDATE:
        break;

      // ── Key rotation + recovery (GH #60) ─────────────────────────────
      // Close the prior active entity_keys row (set valid_to_ts =
      // effective_at) and append the NEW active row. Both writes happen
      // inside the surrounding commit-handler transaction so the
      // identity always has exactly one active key. For KEY_ROTATED the
      // old key signed the tx (dispatcher resolved it via
      // getKeyValidAt at tx.timestamp, when the OLD key was still
      // active). For KEY_RECOVERY the VP signed.
      case TX_TYPES.KEY_ROTATED:
      case TX_TYPES.KEY_RECOVERY:
        if (d.tip_id && d.new_public_key) {
          const prev = dag.getActiveKey("identity", d.tip_id);
          const algorithm = d.algorithm || "ml-dsa-65";
          const effectiveAt = Number(d.effective_at);
          // Close the prior active row at effective_at (rewrite by its
          // valid_from_ts primary key). Once the retirement rule is active,
          // also clamp any window a prior rotation parked beyond effective_at;
          // otherwise a recovery would leave the stolen key resolvable for
          // old timestamps. A row clamped before it opens never matches.
          const clampAll = _keyRetirementActive(_committedCertTimestamp);
          if (prev || clampAll) {
            // Per-identity history (an array): writing through a live
            // full-table cursor is an error on SQLite.
            for (const r of dag.getEntityKeyHistory("identity", d.tip_id)) {
              if (r.valid_to_ts != null && !(clampAll && r.valid_to_ts > effectiveAt)) continue;
              dag.saveEntityKey({
                entity_type: "identity",
                entity_id: d.tip_id,
                public_key: r.public_key,
                algorithm: r.algorithm,
                valid_from_ts: r.valid_from_ts,
                valid_to_ts: effectiveAt,
                source_tx_id: r.source_tx_id,
              });
              if (!clampAll) break;
            }
          }
          // Insert the new active row.
          dag.saveEntityKey({
            entity_type: "identity",
            entity_id: d.tip_id,
            public_key: d.new_public_key,
            algorithm,
            valid_from_ts: effectiveAt,
            valid_to_ts: null,
            source_tx_id: tx.tx_id,
          });
        }
        break;

      // ── Committee rotation (§4 + #34 — chain-of-trust) ───────────────
      // Tx already passed _verifyTxSignature (≥2f+1 sigs from previous
      // committee) and _dedupCheck (rotation_number monotonic) and
      // _statefulCheck (effective_round monotonic, well-formed committee).
      // All that's left is to persist the row to committee_history.
      // saveCommitteeRotation uses INSERT OR REPLACE: re-applying the same
      // row is a no-op, and a snapshot's authoritative row overwrites a prior
      // divergent one (snapshot-handler relies on this). _dedupCheck already
      // rejects duplicate rotation_numbers here, so this path only ever sees
      // a new rotation or an identical re-replay.
      //
      // committed_at: prefer the BFT-Time `_committedCertTimestamp`
      // (median of acks.signed_at at this anchor commit, deterministic
      // across nodes) over `tx.timestamp`. Post-#81 tx.timestamp is a
      // synthetic value derived from effective_round (deterministic but
      // not a meaningful wall-clock — would log "1970-01-01..." in
      // committee_history.committed_at). The cert timestamp gives a real
      // wall-clock that's STILL deterministic across nodes via BFT-Time
      // consensus. Falls back to tx.timestamp if certTimestamp wasn't
      // plumbed (test/legacy paths).
      case TX_TYPES.COMMITTEE_ROTATION: {
        // Split tx.data.cosignatures back into the parallel-array storage
        // shape (committee_history columns). Sort order on tx.data is
        // signer_ref ASC; preserve it here so the stored rows match.
        const cosigs = Array.isArray(d.cosignatures) ? d.cosignatures : [];
        const signer_node_ids = [];
        const signatures = [];
        for (const c of cosigs) {
          if (c && c.signer_kind === "node" && typeof c.signer_ref === "string" && typeof c.signature === "string") {
            signer_node_ids.push(c.signer_ref);
            signatures.push(c.signature);
          }
        }
        dag.saveCommitteeRotation({
          rotation_number: d.rotation_number,
          effective_round: d.effective_round,
          committee: d.new_committee,
          prev_rotation: d.rotation_number - 1,
          signer_node_ids,
          signatures,
          payload_hash: d.payload_hash,
          committed_at: _committedCertTimestamp > 0
            ? _committedCertTimestamp
            : tx.timestamp,
        });
        break;
      }

      // ── No additional derived state needed ──
      case TX_TYPES.JURY_SUMMONS:
      case TX_TYPES.JURY_VOTE_COMMIT:
      case TX_TYPES.JURY_VOTE_REVEAL:
      case TX_TYPES.AI_CLASSIFIER_RESULT:
      case TX_TYPES.APPEAL_FILED:
        break;

      default:
        log.debug(`No derived state handler for tx type: ${tx.tx_type}`);
        break;
    }

    // Unified score effect — single source of truth shared with
    // scoring.computeScore replay (#38). For tx types that don't
    // affect a score, scoreTargetTipId(tx) returns null and this is a
    // no-op. The scores table is part of state_merkle_root, so this
    // write must be deterministic across every node — hence it goes
    // through the same pure function as the read-only replay.
    _applyScoreEffect(tx);

    // Verdict-trigger heap maintenance. Single dispatch, no caller-side
    // tx-type filter — the trigger's own switch (with default: return)
    // decides relevance. Keeping the list in one place avoids drift:
    // the previous design buried this call inside _applyScoreEffect's
    // score-target gate, which silently skipped JURY_SUMMONS (no score
    // effect) and left the heap empty in steady state, so verdicts
    // never fired naturally between restarts.
    if (verdictTrigger) {
      try {
        verdictTrigger.onTxCommitted(tx);
      } catch (err) {
        // Heap-state update failure is non-fatal — the next checkPending
        // will rescan as needed. Log so we notice persistent issues.
        log.warn(`verdict-trigger.onTxCommitted(${tx.tx_type}) failed: ${err.message}`);
      }
    }
  }

  /**
   * Apply the tx's score effect to the scores table. Sole writer for
   * scores rows in commit-handler — closes the dual-writer divergence
   * documented in issues.md Node #38.
   */
  function _applyScoreEffect(tx) {
    const target = scoreTargetTipId(tx);
    if (!target) return;

    const row = dag.getScore(target);
    const cur = row
      ? { score: row.score, offense_count: row.offense_count, frozen: false }
      : initialState();

    // For LINK_PLATFORM: inject the set of prior committed platforms so
    // applyScoreEffect can determine isRelink / cap-reached structurally
    // (matching the computeScore replay path which accumulates this set
    // as it iterates). dag.addTx already ran for this tx, so exclude
    // the current tx_id to get only the truly prior links.
    if (tx.tx_type === TX_TYPES.LINK_PLATFORM && tx.data?.tip_id) {
      const priorLinks = dag.getTxsByTipId(tx.data.tip_id)
        .filter(t => t.tx_type === TX_TYPES.LINK_PLATFORM && t.tx_id !== tx.tx_id);
      cur.linkedPlatforms = new Set(priorLinks.map(t => t.data?.platform).filter(Boolean));
    }

    const next = applyScoreEffect(tx, cur);

    // Skip a write only when (a) the row already exists AND (b) nothing
    // changed. REGISTER_IDENTITY for a brand-new identity leaves the
    // score at score.initial_identity unchanged from cur.score, but the
    // row still has to be written so the scores table contains every
    // registered tip_id (state_merkle_root determinism, #31).
    if (row && next.score === cur.score && next.offense_count === cur.offense_count) {
      return;
    }
    // last_updated from tx.timestamp — same value on every node so the
    // scores row stays in state_merkle_root (issues.md Consensus #31).
    dag.setScore(target, next.score, next.offense_count, tx.timestamp);
  }

  /**
   * Verify the signature on a transaction.
   *
   * GH #51 — single dispatch path: every tx type's signature contract
   * (scope, signer kind, canonical payload) lives in ONE place:
   *
   *   - a per-tx-type schema module in `node/src/schemas/` for tx types
   *     with non-trivial logic (validateRequest, resolveSubject, etc.)
   *   - the registry in `node/src/schemas/_registry.js` for tx types
   *     without a full schema module (most node-emitted envelopes plus
   *     trivial body-signed shapes)
   *
   * The unified `verifyTxSignature(tx, schema, dag)` helper resolves the
   * contract and verifies `tx.signature` against the right key /
   * payload / algorithm. Returns false here on any failure so the caller
   * (`commitOrderedTxs`) treats it as a rejection.
   *
   * Two tx types diverge from the unified single-signature model:
   *
   *   - COMMITTEE_ROTATION is structurally aggregate-signed. The 2f+1
   *     previous-committee sigs over `data.payload_hash` ride as
   *     cosignatures on `tx.data.cosignatures` (signer_kind=node,
   *     signer_ref=node_id). Full cryptographic verification (each sig
   *     valid, signer is in previous committee, quorum reached) runs in
   *     `rules.canCommitteeRotation` from `_statefulCheck` — that layer
   *     has the inputs the generic cosignatures dispatcher doesn't:
   *     previous-committee composition from `committee_history`.
   *     `tx.signature` is NOT used because:
   *       (a) `tx_id` must be byte-identical across all honest
   *           submitters; placing a submitter-derived sig on the
   *           envelope would break that contract under multi-aggregator
   *           submission;
   *       (b) the proposer's signature already lives in
   *           `data.cosignatures` — adding it to `tx.signature`
   *           duplicates state.
   *     So this case gates only on `cosignatures.length > 0` here; the
   *     real check is in `_statefulCheck`.
   *
   *   - Cosignatures (tx.data.cosignatures[]) — additional signers
   *     beyond `tx.signature`. The schema (module or registry entry)
   *     declares the contract via `getCosignatureContract(tx)` and
   *     verifyCosignatures from `_common` resolves each cosigner's key
   *     via dag.getKeyValidAt at tx.timestamp. Used today by
   *     BIND_DOMAIN (user's claim sig) and CONTENT_DISPUTED auto+manual
   *     (creator's escalation authorisation).
   */
  function _verifyTxSignature(tx, { quiet = false } = {}) {
    const tt = tx.tx_type;
    const d = tx.data || {};

    if (tt === TX_TYPES.COMMITTEE_ROTATION) {
      return Array.isArray(d.cosignatures) && d.cosignatures.length > 0;
    }

    try {
      const schema = SCHEMA_FOR_TX_TYPE[tt] ?? null;
      const result = unifiedVerifyTxSignature(tx, schema, dag);
      if (!result.ok) {
        // quiet: the requeue rebuild PROBES whether the old envelope signature
        // survives a prev rewrite , failure there is the expected outcome
        // (re-sign or tombstone follows), not an integrity event. Hundreds of
        // probe warns per burst drowned real failures (2026-07-12).
        if (!quiet) log.warn(`Round-replay signature check failed for ${tt} tx ${tx.tx_id?.slice(0, 16)}: ${result.error}`);
        return false;
      }

      // Cosignatures: schema declares the contract (per-tx_type, may be
      // empty). Dispatcher resolves keys and verifies each entry.
      const contract = _cosignatureContracts(tx);
      if (contract.length > 0) {
        const cosigResult = verifyCosignatures(tx, contract, dag);
        if (!cosigResult.ok) {
          log.warn(`Cosignature check failed for ${tt} tx ${tx.tx_id?.slice(0, 16)}: ${cosigResult.error}`);
          return false;
        }
      }

      return true;
    } catch (err) {
      log.warn(`Signature verification error for ${tt} tx ${tx.tx_id?.slice(0, 16)}: ${err.message}`);
      return false;
    }
  }

  return { commitOrderedTxs, metrics: () => ({ ..._metrics }) };
}

module.exports = { createCommitHandler };
