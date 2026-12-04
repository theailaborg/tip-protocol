/**
 * @file @tip-protocol/node/src/workers/prescan-worker.js
 * @description Async prescan worker loop. Polls the prescan_jobs table,
 * calls the classifier for each modality, aggregates the per-modality
 * results, builds + signs a PRESCAN_COMPLETED tx, and submits it through
 * consensus.
 *
 * Retry policy (per ASYNC_PRESCAN_ARCHITECTURE.md § Degraded handling):
 *
 *   1. Clean signal → emit PRESCAN_COMPLETED with verdict.
 *   2. Soft-degraded (e.g. disagreement_override — classifier returned a
 *      real probability but self-flagged as low-confidence) → emit
 *      PRESCAN_COMPLETED with overall_degraded=true and the real
 *      probability. No retry: retrying with the same input yields the
 *      same low-confidence answer.
 *   3. Hard-degraded (error / non-finite / forced 0.5 neutral) AND
 *      retries < max → release back to queue with backoff.
 *   4. Hard-degraded AND retries exhausted → fail-open with
 *      overall_degraded=true and failed=true (probability=0 is a
 *      placeholder; downstream sees the degraded flag and knows).
 *
 * Fan-out: classifier accepts ONE file per call. For posts with N media
 * items, the worker makes N calls (first one includes text, others
 * file-only) and aggregates the union of modality_results. The
 * aggregator collapses same-modality results by max.
 *
 * Factory function — caller wires in dag + classifierClient + jobs +
 * config. Tests can inject mocks.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { TX_TYPES, PRESCAN_PERMANENT_MEDIA_ERRORS, PRESCAN_JOB, PRESCAN_DOCUMENT_NOT_SCANNED } = require("../../../shared/constants");
const { isDocumentMime } = require("../schemas/media-upload");
const { PRESCAN_WORKER } = require("../../../shared/protocol-constants");
const { nowMs } = require("../../../shared/time");
const { aggregate } = require("../services/prescan-aggregator");
const prescanCompletedSchema = require("../schemas/prescan-completed");
const { nodeSignedAuto, devForcedPrescanTier, preScanContent } = require("../services/helpers");
const { isSkipped, isHeuristicOnly } = require("../services/classifier-client");

const POLL_IDLE_MS = 500;        // how long to sleep when queue is empty
const POLL_BUSY_MS = 50;         // brief breather between claim attempts when pool isn't full
const DEFAULT_CONCURRENCY = 1;   // sequential by default; bump via run({ concurrency }) or env
// Wait-for-real backpressure: below this pending-backlog depth the worker keeps
// retrying the external classifier (with backoff) instead of committing a
// local/fail-open verdict; at/above it, overflow to the local fallback. Default
// ~130k ≈ 12h buffer at ~3 verdicts/s; retry backoff paces a down classifier.
const PRESCAN_MAX_BACKLOG = parseInt(process.env.TIP_PRESCAN_MAX_BACKLOG || "130000", 10);
const PRESCAN_RETRY_WAIT_MS = parseInt(process.env.TIP_PRESCAN_RETRY_WAIT_MS || "5000", 10);
const STAGE_TEXT = "text";
const STAGE_IMAGE = "image";
const STAGE_AUDIO = "audio";

/**
 * Build the worker.
 *
 * @param {Object} deps
 * @param {Object} deps.dag                 DAG facade.
 * @param {Object} deps.jobs                createPrescanJobs() instance.
 * @param {Object} deps.classifierClient    createClassifierClient() instance.
 * @param {Function} deps.submitTx          Consensus submitter.
 * @param {Object} deps.config              Node config (private key + reg id).
 * @param {Object} [deps.log]               Logger (defaults to console).
 * @param {() => number} [deps.now]         Time source for tests.
 * @param {() => Promise<void>} [deps.sleep] Sleep impl for tests.
 */
function createPrescanWorker({ dag, jobs, classifierClient, submitTx, config, log, now: nowFn, sleep: sleepFn, random: randomFn, workerTag = "", mediaService }) {
  if (!dag) throw new Error("prescan-worker: dag required");
  if (!jobs) throw new Error("prescan-worker: jobs required");
  if (!classifierClient) throw new Error("prescan-worker: classifierClient required");
  if (typeof submitTx !== "function") throw new Error("prescan-worker: submitTx required");
  if (!config?.nodePrivateKey) throw new Error("prescan-worker: config.nodePrivateKey required");

  const _failOpenAfterMs = Number(config?.prescanFailOpenAfterMs) || PRESCAN_WORKER.FAIL_OPEN_AFTER_MS;

  const logger = log || console;
  // workerId identifies this worker in the queue's claimed_by column —
  // useful for debugging stuck claims when multiple workers run against
  // the same queue. Has NO effect on signed tx (config.nodeRegisteredId
  // flows separately into nodeSignedAuto for the on-chain signer field).
  const baseId = config.nodeRegisteredId || config.nodeId || `worker_${process.pid}`;
  const workerId = `${baseId}${workerTag}`;
  const now = typeof nowFn === "function" ? nowFn : nowMs;
  // Backlog cap for wait-for-real backpressure: config override (tests) else the env default.
  const maxBacklog = Number.isInteger(config.prescanMaxBacklog) ? config.prescanMaxBacklog : PRESCAN_MAX_BACKLOG;
  const sleep = typeof sleepFn === "function"
    ? sleepFn
    : (ms) => new Promise(r => setTimeout(r, ms));

  let _stopped = false;

  // ── Public loop ─────────────────────────────────────────────────────────

  async function tick() {
    const job = jobs.claim(workerId);
    if (!job) return { worked: false };
    try {
      await _processJob(job);
      return { worked: true, jobId: job.job_id, outcome: "completed" };
    } catch (err) {
      const outcome = _onJobError(job, err);
      return { worked: true, jobId: job.job_id, outcome, error: err };
    }
  }

  // A 503 from submitting the verdict means the node is busy (persistence backpressure, a
  // full mempool): the job runs again shortly. Anything else escaping _processJob is a bug,
  // so the content gets a fail-open instead of sitting in PENDING_PRESCAN until the
  // cross-node trigger picks it up at FAIL_OPEN_AFTER_MS.
  function _onJobError(job, err) {
    if (err && err.status === 503) {
      logger.warn?.(`prescan-worker: ${job.job_id} verdict not accepted (${err.error || "node busy"}); retrying`);
      jobs.releaseForRetry(job.job_id, err.error || "node_busy", now() + PRESCAN_RETRY_WAIT_MS);
      return "deferred";
    }
    logger.error?.(`prescan-worker: unexpected error on ${job.job_id}: ${err?.message || err}`);
    _safeEmitFailOpen(job, `worker_crash: ${err?.message || err}`, err);
    return "crashed";
  }

  /**
   * Run the worker loop. Maintains up to `concurrency` in-flight jobs at a
   * time. Each job's classifier call is IO-bound, so a single Node process
   * can comfortably run many concurrently — typical setting is 4-8.
   *
   * Race-safety: each claim is atomic at the queue layer (SQLite
   * UPDATE…RETURNING), so two concurrent _processJob() calls can't grab
   * the same job. The retry budget (`worker_claim_timeout_ms`) recovers
   * any job left orphaned by a crash mid-processing.
   *
   * @param {Object} [opts]
   * @param {number} [opts.concurrency]  Max in-flight jobs. Default 1
   *   (sequential — same as before). Reads `TIP_PRESCAN_CONCURRENCY` if
   *   not passed.
   */
  async function run(opts = {}) {
    const envConcurrency = parseInt(process.env.TIP_PRESCAN_CONCURRENCY || "", 10);
    const concurrency = Math.max(1, Number.isInteger(opts.concurrency)
      ? opts.concurrency
      : (Number.isInteger(envConcurrency) && envConcurrency > 0 ? envConcurrency : DEFAULT_CONCURRENCY));

    const inFlight = new Set();

    while (!_stopped) {
      // Top up to the concurrency limit: claim + dispatch jobs without
      // awaiting so the classifier calls actually overlap.
      let claimedThisRound = 0;
      while (inFlight.size < concurrency) {
        const task = _runOne();
        if (task === null) break;              // queue empty
        claimedThisRound += 1;
        task.finally(() => inFlight.delete(task));
        inFlight.add(task);
      }

      if (inFlight.size === 0) {
        await sleep(POLL_IDLE_MS);             // queue empty + nothing in flight
      } else if (inFlight.size >= concurrency || claimedThisRound === 0) {
        await Promise.race(inFlight);          // pool full or queue empty — wait for any to finish
      } else {
        await sleep(POLL_BUSY_MS);             // briefly yield, then try to claim more
      }
    }

    // Drain in-flight before returning so the caller can rely on stop()
    // meaning "everything settled."
    if (inFlight.size > 0) await Promise.all(inFlight);
  }

  /**
   * Claim + process one job in the background. Returns the in-flight
   * promise (so the pool can track it) or null when the queue is empty.
   * Mirrors tick()'s error handling but doesn't await — caller manages
   * the lifecycle.
   */
  function _runOne() {
    const job = jobs.claim(workerId);
    if (!job) return null;
    return _processJob(job).catch((err) => { _onJobError(job, err); });
  }

  function stop() { _stopped = true; }

  // ── Private ─────────────────────────────────────────────────────────────

  async function _processJob(job) {
    const payload = job.payload;
    if (!payload || typeof payload !== "object") {
      // Can't classify a corrupt payload. Fail-open so the content
      // moves out of PENDING_PRESCAN — local marker alone would leave
      // the chain inconsistent with the queue until the cross-node
      // trigger catches it at FAIL_OPEN_AFTER_MS.
      _safeEmitFailOpen(job, "payload_not_parseable", null);
      return;
    }

    // The chain already carries a verdict (the cross-node fail-open trigger
    // fired while this job was waiting for a real one): nothing left to
    // commit, so the job ends here instead of re-asking the classifier.
    if (_alreadyDecided(job)) {
      logger.info?.(`prescan-worker: ${job.job_id} content already carries a verdict; finishing without a scan`);
      jobs.markDone(job.job_id);
      return;
    }

    // Email registrations are private and never reach the AI origin
    // classifier: content-service enqueues them with no text and
    // payload.email=true. They complete at once with the same verdict a
    // locally-skipped origin gets, so nothing retries, waits or is left
    // pending for the failover trigger. Pages signed on the signer's own
    // protected site (payload.site_page) complete the same way.
    if (payload.email === true || payload.site_page === true) {
      _submitSkipped(job, payload, {});
      return;
    }

    // Dev-only short-circuit. When TIP_DEV_FORCE_PRESCAN_TIER is set in a
    // non-production environment, bypass the external classifier entirely
    // and use the local heuristic preScanContent (which respects the env
    // and returns a forced HIGH/CRITICAL verdict). Lets dev iterate on the
    // prescan-review UI without depending on classifier flagging behavior.
    // Production paths are physically gated by NODE_ENV inside the helper.
    if (devForcedPrescanTier(payload.origin_code)) {
      const text = typeof payload.text === "string" ? payload.text : "";
      const ps = preScanContent(text, payload.origin_code, {}, payload.content_type);
      _submitPrescanCompleted({
        ctid: job.ctid,
        probability: ps.probability,
        tier: ps.tier,
        flagged: ps.flagged,
        overall_degraded: false,
        content_type: payload.content_type,
        content_type_meta: payload.content_type_meta || { hint_provided: null, resolution: "derived", reason: null },
        modality_results: [],
        classifier_version: "dev_forced_tier",
        classifier_providers_used: "dev_forced_tier",
        completed_at: now(),
        failed: false,
        failure_reason: null,
      });
      jobs.markDone(job.job_id);
      return;
    }

    let modalityResults;
    let mediaResults = [];
    let providersUsed;
    let classifierVersion;
    let skipped = false;
    try {
      const scan = await _runClassifierScan(job, payload);
      if (scan.handled) return;
      modalityResults = scan.modalityResults;
      mediaResults = scan.mediaResults || [];
      providersUsed = scan.providersUsed;
      classifierVersion = scan.classifierVersion;
      skipped = !!scan.skipped;
    } catch (err) {
      _handleHardFailure(job, err);
      return;
    }

    const contentType = payload.content_type;

    // Locally-skipped (non-OH origin OR classifier-side skip): emit clean
    // verdict directly. No real verdict to produce — classifier deliberately
    // didn't run.
    //
    // probability=0.5 is the canonical "no signal" neutral (same convention
    // as fail-open and the aggregator's _clamp01 fallback). probability=0
    // would imply "definitely human" which contradicts AG/AA self-disclosure
    // and is misleading for any consumer that doesn't check the providers
    // field. overall_degraded=false: this is NOT a degraded scan, it's an
    // intentional policy skip — downstream distinguishes via
    // classifier_providers_used="skipped_locally" instead.
    if (skipped) {
      _submitSkipped(job, payload, { mediaResults, providersUsed, classifierVersion });
      return;
    }

    // Aggregate using the primary-floor algorithm. content_type comes
    // off the enqueued payload (resolved at register time).
    const agg = aggregate(modalityResults, contentType);

    // Local-fallback responses are terminal: the external classifier is
    // unreachable, so retrying just re-invokes the same down service and
    // re-derives the same fallback. Skip the retry budget entirely and
    // commit the fail-open immediately when the bytes had no local signal
    // (e.g. image content with no local model). Text-only fallback isn't
    // hard-degraded, so it never reaches this branch — it commits cleanly
    // below as a local_fallback verdict.
    const isLocalFallback = typeof providersUsed === "string" && providersUsed.includes("local_fallback");

    // Hard-degraded path: at least one modality produced no usable signal
    // (error / non-finite / forced 0.5). Retry if budget remains — these
    // are transient and a re-run may yield a real probability — UNLESS the
    // signal came from local fallback (retrying a down classifier is futile).
    if (agg.overall_hard_degraded) {
      // The classifier said it will never take this file: waiting for a
      // "real" verdict is futile, so fail open now with whatever signal the
      // other modalities produced.
      const rejected = _permanentMediaRejection(agg.modality_results);
      if (rejected) {
        logger.warn?.(`prescan-worker: classifier cannot process media on ${job.job_id} (${rejected}); failing open`);
        _emitFailOpen(job, contentType, `classifier_rejected_media: ${rejected}`, {
          probability: agg.probability,
          modalityResults: agg.modality_results,
          mediaResults,
        });
        return;
      }
      if (!isLocalFallback && job.retries < PRESCAN_WORKER.MAX_RETRIES_ON_DEGRADED) {
        jobs.releaseForRetry(job.job_id, "hard_degraded_signal", now() + PRESCAN_RETRY_WAIT_MS);
        return;
      }
      // Prefer the real verdict: while the backlog has room, keep waiting for the
      // external classifier (re-queue with backoff) rather than committing a
      // local/fail-open verdict. Overflow to fail-open only when the buffer fills.
      if (dag.countPendingPrescanJobs() < maxBacklog) {
        jobs.releaseForRetry(job.job_id, "awaiting_real_classifier", now() + PRESCAN_RETRY_WAIT_MS);
        return;
      }
      // Buffer full — fail-open. Preserve whatever the aggregator produced
      // (a non-hard modality may have given a usable number); only fall
      // back to the no-signal neutral when the aggregator itself has no
      // probability to share.
      _emitFailOpen(job, contentType, isLocalFallback ? "local_fallback_no_media_signal" : "hard_degraded_after_retries", {
        probability: agg.probability,
        modalityResults: agg.modality_results,
        mediaResults,
      });
      return;
    }

    // Soft-degraded OR clean: ship the probability through. Soft cases
    // (e.g. disagreement_override) carry a real classifier number that
    // would just repeat on retry — record it with overall_degraded=true
    // so downstream consumers know it's low-confidence.
    const tier = prescanCompletedSchema.tierFromProbability(agg.probability);
    const flagged = tier === "high" || tier === "critical";

    const data = {
      ctid: job.ctid,
      probability: agg.probability,
      tier,
      flagged,
      overall_degraded: agg.overall_degraded,
      content_type: contentType,
      content_type_meta: payload.content_type_meta || { hint_provided: null, resolution: "derived", reason: null },
      modality_results: agg.modality_results,
      media_results: mediaResults,
      classifier_version: classifierVersion || "unknown",
      classifier_providers_used: providersUsed || "unknown",
      completed_at: now(),
      failed: false,
      failure_reason: null,
    };
    _submitPrescanCompleted(data);
    jobs.markDone(job.job_id);
  }

  // Clean "skipped" verdict: the classifier deliberately did not run (a
  // locally-skipped origin, a document-only post, an email). One builder so
  // every skip commits the same PRESCAN_COMPLETED shape.
  function _submitSkipped(job, payload, { mediaResults = [], providersUsed, classifierVersion }) {
    const probability = 0.5;
    const tier = prescanCompletedSchema.tierFromProbability(probability);
    const flagged = tier === "high" || tier === "critical";
    _submitPrescanCompleted({
      ctid: job.ctid,
      probability,
      tier,
      flagged,
      overall_degraded: false,
      content_type: payload.content_type,
      content_type_meta: payload.content_type_meta || { hint_provided: null, resolution: "derived", reason: null },
      modality_results: [],
      media_results: mediaResults,
      classifier_version: classifierVersion || "n/a",
      classifier_providers_used: providersUsed || "skipped_locally",
      completed_at: now(),
      failed: false,
      failure_reason: null,
    });
    jobs.markDone(job.job_id);
  }

  // The network commits the neutral verdict this long after the content was
  // registered, so waiting past it cannot change the outcome. Same clock the
  // cross-node trigger reads (content.registered_at).
  function _failOpenDeadline(job) {
    const content = dag.getContent(job.ctid);
    const from = Number(content?.registered_at) || Number(job.created_at) || now();
    return from + _failOpenAfterMs - PRESCAN_JOB.BUDGET_MARGIN_MS;
  }

  function _alreadyDecided(job) {
    const content = dag.getContent(job.ctid);
    return !!content && content.prescan_status === "completed";
  }

  function _permanentMediaRejection(modalityResults) {
    for (const m of modalityResults || []) {
      const err = typeof m.error === "string" ? m.error : "";
      const code = PRESCAN_PERMANENT_MEDIA_ERRORS.find(c => err.includes(c));
      if (code) return code;
    }
    return null;
  }

  function _handleHardFailure(job, err) {
    const msg = err?.message || String(err);
    if (job.retries < PRESCAN_WORKER.MAX_RETRIES_ON_ERROR) {
      logger.warn?.(`prescan-worker: classifier call failed on ${job.job_id} (retry ${job.retries + 1}): ${msg}`);
      jobs.releaseForRetry(job.job_id, msg, now() + PRESCAN_RETRY_WAIT_MS);
      return;
    }
    // Prefer the real verdict: wait (re-queue with backoff) while the backlog has
    // room; overflow to local fail-open only when the buffer is full.
    if (dag.countPendingPrescanJobs() < maxBacklog) {
      jobs.releaseForRetry(job.job_id, "awaiting_real_classifier", now() + PRESCAN_RETRY_WAIT_MS);
      return;
    }
    logger.warn?.(`prescan-worker: classifier exhausted retries on ${job.job_id}; failing open: ${msg}`);
    _emitFailOpen(job, job.payload?.content_type, `error_after_retries: ${msg}`);
  }

  /**
   * Defensive wrapper around _emitFailOpen for use in catch handlers.
   * If _emitFailOpen itself throws (consensus submitter error, sign
   * failure), we fall back to the previous behaviour — markFailed
   * locally and let the cross-node prescan-completion-trigger emit
   * the fail-open after FAIL_OPEN_AFTER_MS. Never throws.
   */
  function _safeEmitFailOpen(job, reason, originalErr) {
    try {
      _emitFailOpen(job, job?.payload?.content_type, reason);
    } catch (emitErr) {
      logger.error?.(
        `prescan-worker: emit fail-open failed for ${job?.job_id}: ${emitErr?.message || emitErr}` +
        " — falling back to local mark; cross-node trigger will handle"
      );
      try { jobs.markFailed(job.job_id, originalErr || reason); }
      catch { /* nothing we can do */ }
    }
  }

  function _emitFailOpen(job, contentType, reason, opts = {}) {
    // Preserve the classifier's probability when we have one — fail-open
    // should not overwrite a real number from a modality that actually
    // worked. Fall back to 0.5 (the canonical "no signal" neutral, matching
    // the aggregator's _clamp01 fallback and the all-hard-degraded
    // short-circuit) when the classifier never produced a usable value
    // (network error, corrupt payload, worker crash). probability=0 is
    // never used here — that would imply "definitely human," a verdict
    // the classifier never produced.
    const probability = Number.isFinite(opts.probability) ? opts.probability : 0.5;
    const modalityResults = Array.isArray(opts.modalityResults) ? opts.modalityResults : [];
    const mediaResults = Array.isArray(opts.mediaResults) ? opts.mediaResults : [];
    const tier = prescanCompletedSchema.tierFromProbability(probability);
    const flagged = tier === "high" || tier === "critical";
    const data = {
      ctid: job.ctid,
      probability,
      tier,
      flagged,
      overall_degraded: true,
      content_type: contentType || "multi",
      content_type_meta: { hint_provided: null, resolution: "fail_open", reason: null },
      modality_results: modalityResults,
      media_results: mediaResults,
      classifier_version: "unknown",
      classifier_providers_used: "fail_open",
      completed_at: now(),
      failed: true,
      failure_reason: reason,
    };
    _submitPrescanCompleted(data);
    jobs.markFailed(job.job_id, reason);
  }

  // Media pre-scans may run as a classifier job (202). The job id and the poll
  // state live on the queue row, so a restarted worker resumes the same job.
  // Presigned links cover the whole job budget: a queued job fetches them late.
  async function _mediaScan(job, { originCode, text, media, cleared, authorTip }) {
    if (job.classifier_job_id) return _pollClassifierJob(job);
    const files = await mediaService.presignForClassifier(media, { ttlSec: PRESCAN_JOB.MEDIA_URL_TTL_SEC });
    const request = {
      originCode, text, files,
      creatorClearedCount: cleared, authorTipId: authorTip,
      clientRef: job.job_id,
    };
    let res;
    try {
      res = await classifierClient.prescan(request);
    } catch (err) {
      if (!_isCutOff(err)) throw err;
      // The classifier keeps working after the connection is cut; the same
      // client_ref returns that job instead of starting a second download.
      logger.warn?.(`prescan-worker: classifier call cut off on ${job.job_id} (${err.message || err.code}); resending by client_ref`);
      res = await classifierClient.prescan(request);
    }
    if (!res || !res.pending) return { response: res };
    if (res.state === "failed") return _classifierJobFailed(job, res.error || "job_failed");
    jobs.setClassifierRef(job.job_id, res.job_id);
    _deferPoll(job, 0, _pollDelay(0, res.poll_after_ms));
    return { handled: true };
  }

  async function _pollClassifierJob(job) {
    if (now() > _failOpenDeadline(job)) {
      logger.warn?.(`prescan-worker: classifier job ${job.classifier_job_id} for ${job.job_id} reached the fail-open deadline; failing open`);
      _emitFailOpen(job, job.payload?.content_type, "classifier_job_timeout");
      return { handled: true };
    }
    const polls = (Number(job.classifier_polls) || 0) + 1;
    if (typeof classifierClient.prescanStatus !== "function") {
      jobs.setClassifierRef(job.job_id, null);
      _deferPoll(job, polls, 0, "classifier_without_jobs");
      return { handled: true };
    }
    let status;
    try {
      status = await classifierClient.prescanStatus(job.classifier_job_id);
    } catch (err) {
      // A failed poll says nothing about the job, so it is never a retry.
      logger.warn?.(`prescan-worker: status poll failed for ${job.job_id} (${err.message || err.code}); polling again later`);
      _deferPoll(job, polls, _pollDelay(polls));
      return { handled: true };
    }
    if (status.state === "done") {
      if (status.result) return { response: status.result };
      return _classifierJobFailed(job, "job_result_missing");
    }
    if (status.state === "failed") return _classifierJobFailed(job, status.error || "job_failed");
    if (status.state === "lost") {
      logger.warn?.(`prescan-worker: classifier lost job ${job.classifier_job_id} for ${job.job_id}; resubmitting`);
      jobs.setClassifierRef(job.job_id, null);
      _deferPoll(job, polls, 0, "classifier_job_lost");
      return { handled: true };
    }
    _deferPoll(job, polls, _pollDelay(polls, status.poll_after_ms));
    return { handled: true };
  }

  // A failed job is resubmitted with fresh links through the normal retry
  // budget, unless the classifier says the media itself can never be scanned.
  function _classifierJobFailed(job, error) {
    jobs.setClassifierRef(job.job_id, null);
    const rejected = PRESCAN_PERMANENT_MEDIA_ERRORS.find(c => String(error).includes(c));
    if (rejected) {
      _emitFailOpen(job, job.payload?.content_type, `classifier_rejected_media: ${rejected}`);
      return { handled: true };
    }
    throw { code: "classifier_job_failed", message: `classifier job failed: ${error}` };
  }

  function _isCutOff(err) {
    if (err?.code === "classifier_timeout") return true;
    return err?.code === "classifier_http_error" && [502, 504, 524].includes(err.status);
  }

  function _deferPoll(job, polls, delayMs, note = "awaiting_classifier_job") {
    jobs.deferForPoll(job.job_id, { retryAfter: now() + delayMs, polls, note });
  }

  // The classifier sets the cadence when it sends one; otherwise back off on a
  // fixed schedule. Jitter keeps jobs out of step. No estimate from file size:
  // throughput is the classifier's to know, not ours to guess.
  function _pollDelay(polls, hintMs) {
    let base = polls === 0
      ? PRESCAN_JOB.POLL_FIRST_MS
      : (PRESCAN_JOB.POLL_STEPS_MS[polls - 1] ?? PRESCAN_JOB.POLL_MAX_MS);
    if (Number.isFinite(hintMs) && hintMs > 0) base = hintMs;
    const clamped = Math.min(PRESCAN_JOB.POLL_MAX_MS, Math.max(PRESCAN_JOB.POLL_MIN_MS, base));
    const r = typeof randomFn === "function" ? randomFn() : Math.random();
    return Math.round(clamped * (1 + (r * 2 - 1) * PRESCAN_JOB.POLL_JITTER));
  }

  function _submitPrescanCompleted(data) {
    const txBody = {
      tx_type: TX_TYPES.PRESCAN_COMPLETED,
      timestamp: now(),
      data,
    };
    const signed = nodeSignedAuto(txBody, config, dag);
    submitTx(signed);
  }

  /**
   * Run the classifier scan: ONE POST /v1/prescan carrying text plus a
   * presigned files[] entry per media item (v2 by-reference contract, no
   * per-media fan-out, no base64). Returns the per-modality result
   * entries, attributed per file via the echoed media_id.
   */
  async function _runClassifierScan(job, payload) {
    const text = typeof payload.text === "string" ? payload.text : "";
    const originCode = payload.origin_code;
    const allMedia = Array.isArray(payload.media) ? payload.media : [];
    const cleared = Number.isInteger(payload.creator_cleared_count) ? payload.creator_cleared_count : 0;
    const authorTip = payload.author_tip_id || undefined;

    // Documents are not scanned yet: they never reach the classifier (no
    // download of a large file it would refuse) and are recorded per file as
    // not scanned, so text and other media still get a real verdict.
    const media = allMedia.filter(m => !isDocumentMime(m && m.mime));
    const notScanned = allMedia.filter(m => isDocumentMime(m && m.mime)).map(m => ({
      media_id: m.media_id, mime: m.mime, probability: null, provider: PRESCAN_DOCUMENT_NOT_SCANNED,
    }));
    if (media.length === 0 && notScanned.length > 0 && text.trim() === "") {
      return {
        modalityResults: [],
        mediaResults: notScanned,
        providersUsed: PRESCAN_DOCUMENT_NOT_SCANNED,
        classifierVersion: "n/a",
        skipped: true,
      };
    }

    const calls = [];
    if (media.length === 0) {
      calls.push(classifierClient.prescan({ originCode, text, creatorClearedCount: cleared, authorTipId: authorTip }));
    } else {
      if (!mediaService) {
        throw new Error("prescan-worker: mediaService not wired but payload carries media[]");
      }
      const outcome = await _mediaScan(job, { originCode, text, media, cleared, authorTip });
      if (outcome.handled) return outcome;
      calls.push(outcome.response);
    }

    const responses = await Promise.all(calls);

    // Special-case: locally-skipped (non-OH origins) — emit a no-modality
    // verdict and skip the aggregator path. Downstream sees prob=0, low
    // tier, not flagged.
    if (responses.length === 1 && isSkipped(responses[0])) {
      return {
        modalityResults: [],
        providersUsed: responses[0].provider_used,
        classifierVersion: responses[0].classifier_version || "n/a",
        skipped: true,
      };
    }

    // Quality gate: heuristic-only responses shouldn't drive verdicts.
    // Surface as degraded so the aggregator handles them like other
    // unreliable signals.
    const modalityResults = [];
    const mediaResults = [];
    const providers = new Set();
    // Per-file attribution by the modality result's own media_id (the
    // classifier echoes files[].media_id back), so it holds whether one
    // response carries a single media entry or many.
    const mediaById = new Map(media.map(m => [m.media_id, m]));
    let version;
    for (const r of responses) {
      if (!r) continue;
      providers.add(r.provider_used || "unknown");
      version = version || r.classifier_version;
      const heuristicOnly = isHeuristicOnly(r);
      for (const m of r.modality_results || []) {
        modalityResults.push({
          ...m,
          // Mark heuristic-only modality results as degraded — the
          // aggregator already treats degraded entries as unreliable.
          error: m.error || (heuristicOnly ? "heuristic_only_unreliable" : null),
        });
        // Per-FILE attribution: skip the text entry; map other modalities
        // back to their media ref by media_id. The aggregator max-collapses
        // same-modality entries for the verdict, so without this tagging the
        // per-file scores would be unrecoverable once the bytes are
        // retention-deleted or the model version moves on.
        if (m.modality !== "text") {
          const mm = m.media_id != null ? mediaById.get(m.media_id) : null;
          if (mm) {
            mediaResults.push({
              media_id: mm.media_id,
              mime: mm.mime,
              probability: Number.isFinite(m.probability) ? m.probability : null,
              provider: m.provider || r.provider_used || null,
            });
          }
        }
      }
    }

    return {
      modalityResults,
      mediaResults: mediaResults.concat(notScanned),
      providersUsed: Array.from(providers).join("|"),
      classifierVersion: version || "unknown",
    };
  }

  return { tick, run, stop };
}

module.exports = { createPrescanWorker };
