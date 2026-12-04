"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");

const { getGenesisPayload } = require(path.resolve(__dirname, "../../src/genesis"));
const PC = require(path.join(SHARED, "protocol-constants"));
try { PC._resetForTesting(); } catch { /* already initialised */ }
PC.init(getGenesisPayload().protocol_constants);

const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.resolve(__dirname, "../../src/dag"));
const { createPrescanJobs } = require(path.resolve(__dirname, "../../src/services/prescan-jobs"));
const { createPrescanWorker } = require(path.resolve(__dirname, "../../src/workers/prescan-worker"));
const { TX_TYPES } = require(path.join(SHARED, "constants"));

// ── Mocks + helpers ───────────────────────────────────────────────────────
function makeClock(start = 1779800000000) {
  let t = start;
  return { now: () => t, advance: (ms) => { t += ms; }, set: (ms) => { t = ms; } };
}

function makeSubmitter() {
  const txs = [];
  const s = {
    txs, busyFor: 0,
    submitTx: (tx) => {
      if (s.busyFor > 0) { s.busyFor--; throw { status: 503, error: "Transaction not accepted: persistence_backpressure", code: "persistence_backpressure" }; }
      txs.push(tx);
      return { tx_id: tx.tx_id };
    },
  };
  return s;
}

// Build a classifier-client mock from a single response generator. The
// generator receives ({ originCode, text, file }) and returns a partial
// /v1/prescan response shape that we use to populate modality_results.
function makeClassifier(handler) {
  return {
    prescan: async (args) => handler(args),
    stage1:  async () => ({}),
    providers: async () => ({}),
    health:    async () => ({}),
  };
}

// Helper: deterministic response shape matching real /v1/prescan.
function R({ modalities = [], provider = "ensemble(ollama,statistical,heuristic)", version = "2.0.0", skipped = false }) {
  if (skipped) {
    return {
      flagged: false, probability: 0, modalities_analyzed: [], modality_results: [],
      provider_used: "skipped_locally", processing_ms: 0, locally_skipped: true,
    };
  }
  const top = modalities.length ? modalities.map(m => m.probability).reduce((a, b) => Math.max(a, b)) : 0;
  return {
    flagged: false,
    probability: top,
    modalities_analyzed: modalities.map(m => m.modality),
    modality_results: modalities.map(m => ({
      media_id: m.media_id ?? null,
      modality: m.modality,
      probability: m.probability,
      weight: m.weight ?? 0.5,
      provider: m.provider || provider,
      features_used: m.features_used || [],
      reasoning: null,
      processing_ms: 1000,
      error: m.error || null,
    })),
    provider_used: provider,
    classifier_version: version,
    processing_ms: 1500,
    recommended_status: "verified",
    grace_window_hours: 24,
    note: null,
  };
}

// Fake media-service for worker tests — fetchForClassifier() returns
// canned {base64, mime} files keyed by media_id. resolveRefs() not used
// by the worker but kept for parity with the real shape.
function makeMediaService(filesByMediaId = {}) {
  return {
    async resolveRefs(media) {
      return Array.isArray(media) ? media.map(m => ({ media_id: m.media_id, mime: m.mime })) : [];
    },
    async fetchForClassifier(media) {
      if (!Array.isArray(media)) return [];
      return media.map(m => {
        const f = filesByMediaId[m.media_id];
        if (!f) throw new Error(`fake-media-service: no entry for ${m.media_id}`);
        return { base64: f.base64, mime: m.mime || f.mime };
      });
    },
    async presignForClassifier(media) {
      if (!Array.isArray(media)) return [];
      return media.map(m => {
        const f = filesByMediaId[m.media_id];
        if (!f) throw new Error(`fake-media-service: no entry for ${m.media_id}`);
        return { media_id: m.media_id, mime: m.mime || f.mime, url: `https://bucket.s3.ap-south-1.amazonaws.com/${m.media_id}?sig` };
      });
    },
  };
}

async function setup({ now, classifierHandler, mediaService, maxBacklog }) {
  await initCrypto();
  const kp = generateMLDSAKeypair();
  const dag = initDAG({ dbPath: ":memory-test:" });
  // Register the worker's signing node so verifyTx-style checks downstream
  // (commit-handler) won't reject. Worker tests don't run commit-handler;
  // we only validate tx shape + queue state here.
  dag.saveNode?.({
    node_id: "tip://node/efbe3707224fb785",
    public_key: kp.publicKey,
    status: "active",
  });
  const config = {
    nodeRegisteredId: "tip://node/efbe3707224fb785",
    nodePrivateKey: kp.privateKey,
    // Wait-for-real backpressure. Suites here assert the fail-open path, so
    // default the cap to 0 (buffer always "full" → overflow to fail-open). The
    // wait-below-cap test passes a positive maxBacklog to get the retry/wait path.
    prescanMaxBacklog: maxBacklog ?? 0,
  };
  const jobs = createPrescanJobs({ dag, now });
  // Claims are gated on the content row existing (REGISTER_CONTENT
  // committed); worker tests treat that as fixture background, so enqueue
  // seeds the row.
  const rawEnqueue = jobs.enqueue;
  jobs.enqueue = (args) => {
    dag.saveContent({ ctid: args.ctid, origin_code: "OH", content_hash: "h", author_tip_id: "a", signer_tip_id: "a", cna_version: "v1", registered_at: 1 });
    return rawEnqueue(args);
  };
  const submitter = makeSubmitter();
  const classifier = makeClassifier(classifierHandler);
  const worker = createPrescanWorker({
    dag, jobs, classifierClient: classifier,
    submitTx: submitter.submitTx, config,
    log: { info: () => {}, warn: () => {}, error: () => {} },
    now, mediaService,
  });
  return { dag, jobs, classifier, submitter, worker };
}

const CTID = "tip://c/OH-7f2a91bc3d5e4a-a3f8";

// ── tick — happy path ─────────────────────────────────────────────────────
describe("tick — happy path", () => {
  test("text-only OH content → emits PRESCAN_COMPLETED with clean verdict", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({ modalities: [{ modality: "text", probability: 0.21 }] }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "human-ish writing", origin_code: "OH", content_type: "text" },
    });
    const r = await worker.tick();
    expect(r.outcome).toBe("completed");
    expect(submitter.txs).toHaveLength(1);
    const tx = submitter.txs[0];
    expect(tx.tx_type).toBe(TX_TYPES.PRESCAN_COMPLETED);
    expect(tx.data.ctid).toBe(CTID);
    expect(tx.data.probability).toBe(0.21);
    expect(tx.data.tier).toBe("low");
    expect(tx.data.flagged).toBe(false);
    expect(tx.data.overall_degraded).toBe(false);
    expect(tx.data.failed).toBe(false);
    expect(tx.data.content_type).toBe("text");
    expect(jobs.getByCtid(CTID)).toBeNull();   // success deletes the row (retention fix)
  });

  test("CRITICAL probability → tier + flagged set", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({ modalities: [{ modality: "text", probability: 0.985 }] }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "ai-style", origin_code: "OH", content_type: "text" },
    });
    await worker.tick();
    expect(submitter.txs[0].data.tier).toBe("critical");
    expect(submitter.txs[0].data.flagged).toBe(true);
  });

  test("non-OH origin → locally skipped, no modality results, fail-open-style verdict", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      // Mirror the real classifier-client's behaviour: short-circuit on
      // non-OH origins by returning the skipped shape.
      classifierHandler: (args) => args.originCode === "OH"
        ? R({ modalities: [{ modality: "text", probability: 0.1 }] })
        : R({ skipped: true }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "x", origin_code: "AG", content_type: "text" },
    });
    await worker.tick();
    // Locally-skipped shape: probability=0.5 (no-signal neutral, matching
    // fail-open + aggregator convention — not 0 which would imply
    // "definitely human" and contradict AG self-disclosure). degraded=false
    // because this is an INTENTIONAL skip, not a classifier failure;
    // downstream tells the difference via classifier_providers_used.
    expect(submitter.txs[0].data.probability).toBe(0.5);
    expect(submitter.txs[0].data.overall_degraded).toBe(false);
    expect(submitter.txs[0].data.failed).toBe(false);
    expect(["low", "elevated"]).toContain(submitter.txs[0].data.tier);
    expect(submitter.txs[0].data.flagged).toBe(false);
    expect(submitter.txs[0].data.modality_results).toEqual([]);
    expect(submitter.txs[0].data.classifier_providers_used).toMatch(/skipped/);
  });

  test("multimodal text + image → single classifier call, both modalities in tx", async () => {
    const clock = makeClock();
    const MID_A = "a".repeat(64);
    const mediaService = makeMediaService({ [MID_A]: { base64: "<b64>", mime: "image/png" } });
    const { jobs, submitter, worker, classifier } = await setup({
      now: clock.now,
      mediaService,
      classifierHandler: () => R({ modalities: [
        { modality: "text",  probability: 0.30 },
        { modality: "image", probability: 0.80 },
      ] }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: {
        text: "caption",
        origin_code: "OH",
        content_type: "image",
        media: [{ media_id: MID_A, mime: "image/png" }],
      },
    });
    await worker.tick();
    expect(submitter.txs[0].data.modality_results).toHaveLength(2);
    const m = submitter.txs[0].data.modality_results.map(x => x.modality).sort();
    expect(m).toEqual(["image", "text"]);
  });

  test("N images → one files[] call, union of modality_results, per-file by media_id", async () => {
    const clock = makeClock();
    let callCount = 0;
    let lastArgs = null;
    const MID_A = "a".repeat(64);
    const MID_B = "b".repeat(64);
    const mediaService = makeMediaService({
      [MID_A]: { base64: "b64a", mime: "image/png" },
      [MID_B]: { base64: "b64b", mime: "image/jpeg" },
    });
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      mediaService,
      classifierHandler: (args) => {
        callCount += 1;
        lastArgs = args;
        // One call carries text + all media; each media result echoes its media_id.
        return R({ modalities: [
          { modality: "text", probability: 0.10 },
          { modality: "image", probability: 0.40, media_id: MID_A },
          { modality: "image", probability: 0.95, media_id: MID_B },
        ] });
      },
    });
    jobs.enqueue({
      ctid: CTID,
      payload: {
        text: "x", origin_code: "OH", content_type: "image",
        media: [
          { media_id: MID_A, mime: "image/png" },
          { media_id: MID_B, mime: "image/jpeg" },
        ],
      },
    });
    await worker.tick();
    // Single request, both media delivered by reference in files[].
    expect(callCount).toBe(1);
    expect(lastArgs.files).toEqual([
      { media_id: MID_A, mime: "image/png", url: `https://bucket.s3.ap-south-1.amazonaws.com/${MID_A}?sig` },
      { media_id: MID_B, mime: "image/jpeg", url: `https://bucket.s3.ap-south-1.amazonaws.com/${MID_B}?sig` },
    ]);
    // After collapseSameModality, the image entry should be the max (0.95).
    const tx = submitter.txs[0];
    const img = tx.data.modality_results.find(m => m.modality === "image");
    expect(img.probability).toBe(0.95);

    // Per-FILE scores survive the collapse, tagged by their own media_id.
    expect(tx.data.media_results).toEqual([
      { media_id: MID_A, mime: "image/png", probability: 0.40, provider: "ensemble(ollama,statistical,heuristic)" },
      { media_id: MID_B, mime: "image/jpeg", probability: 0.95, provider: "ensemble(ollama,statistical,heuristic)" },
    ]);
  });

  test("text-only content → media_results empty", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({ modalities: [{ modality: "text", probability: 0.21 }] }),
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "x", origin_code: "OH", content_type: "text" } });
    await worker.tick();
    expect(submitter.txs[0].data.media_results).toEqual([]);
  });
});

// ── tick: jobs that must not loop ─────────────────────────────────────────
describe("tick: no wait-for-real loop when a verdict cannot come", () => {
  test("classifier permanently rejects a media file (file_too_large) → fail-open now, no retry", async () => {
    const clock = makeClock();
    const mediaService = makeMediaService({ m1: { base64: "x", mime: "video/mp4" } });
    let calls = 0;
    const { jobs, submitter, worker } = await setup({
      now: clock.now, mediaService, maxBacklog: 1000,
      classifierHandler: () => {
        calls += 1;
        return R({ modalities: [
          { modality: "text", probability: 0.3 },
          { media_id: "m1", modality: "video", probability: null, weight: 0, error: "download_failed: file_too_large: 15031551355 bytes exceeds 524288000 limit" },
        ] });
      },
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "x", origin_code: "OH", content_type: "video", media: [{ media_id: "m1", mime: "video/mp4" }] },
    });
    await worker.tick();
    expect(calls).toBe(1);
    expect(submitter.txs).toHaveLength(1);
    const tx = submitter.txs[0];
    expect(tx.tx_type).toBe(TX_TYPES.PRESCAN_COMPLETED);
    expect(tx.data.failed).toBe(true);
    expect(tx.data.failure_reason).toBe("classifier_rejected_media: file_too_large");
    const job = jobs.getByCtid(CTID);
    expect(job.status).toBe("failed");
    expect(job.retries).toBe(0);
  });

  test("a job whose content already carries an on-chain verdict is finished without a scan", async () => {
    const clock = makeClock();
    let calls = 0;
    const { dag, jobs, submitter, worker } = await setup({
      now: clock.now, maxBacklog: 1000,
      classifierHandler: () => { calls += 1; return R({ modalities: [{ modality: "text", probability: 0.5 }] }); },
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "x", origin_code: "OH", content_type: "text" } });
    // the cross-node fail-open trigger committed PRESCAN_COMPLETED meanwhile
    dag.saveContent({ ...dag.getContent(CTID), prescan_status: "completed" });
    const r = await worker.tick();
    expect(r.outcome).toBe("completed");
    expect(calls).toBe(0);
    expect(submitter.txs).toHaveLength(0);
    expect(jobs.getByCtid(CTID)).toBeNull();   // done rows are deleted
  });

  test("a job still pending on chain keeps the wait-for-real path (transient degrade)", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now, maxBacklog: 1000,
      classifierHandler: () => R({ modalities: [{ modality: "text", probability: 0.5 }] }),
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "x", origin_code: "OH", content_type: "text" } });
    await worker.tick();
    expect(submitter.txs).toHaveLength(0);
    expect(jobs.getByCtid(CTID).status).toBe("queued");
  });
});

// ── tick — degraded path ──────────────────────────────────────────────────
describe("tick — degraded signal handling", () => {
  test("hard-degraded response (forced 0.5) → release for retry (under retry budget)", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({ modalities: [{ modality: "text", probability: 0.5 }] }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "x", origin_code: "OH", content_type: "text" },
    });
    await worker.tick();
    expect(submitter.txs).toHaveLength(0);
    const job = jobs.getByCtid(CTID);
    expect(job.status).toBe("queued");
    expect(job.retries).toBe(1);
    expect(job.last_error).toBe("hard_degraded_signal");
  });

  test("local-fallback hard-degraded → fail-open immediately, NO retry (down classifier won't recover on retry)", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      // Image-primary content where the local fallback stubs the image at
      // 0.5 (no local model). provider_used=local_fallback signals the
      // external classifier is down — retrying is futile.
      classifierHandler: () => R({
        modalities: [{ modality: "image", probability: 0.5 }],
        provider: "local_fallback",
      }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "", origin_code: "OH", content_type: "image" },
    });
    await worker.tick();
    // Committed on the FIRST tick — no retry consumed.
    expect(submitter.txs).toHaveLength(1);
    const tx = submitter.txs[0];
    expect(tx.data.failed).toBe(true);
    expect(tx.data.failure_reason).toBe("local_fallback_no_media_signal");
    // No retry was consumed — committed on the first tick (retries=0).
    const job = jobs.getByCtid(CTID);
    expect(job.retries).toBe(0);
  });

  test("below backlog cap: down classifier re-queues to wait for the real verdict, does NOT fail-open", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      maxBacklog: 1000, // buffer has room → wait for the real classifier, no fake verdict
      classifierHandler: () => R({
        modalities: [{ modality: "image", probability: 0.5 }],
        provider: "local_fallback",
      }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "", origin_code: "OH", content_type: "image" },
    });
    await worker.tick();
    // No verdict committed — the job is held (re-queued) awaiting the real classifier.
    expect(submitter.txs).toHaveLength(0);
    const job = jobs.getByCtid(CTID);
    expect(job).not.toBeNull();
    expect(job.status).toBe("queued");
    expect(job.retries).toBeGreaterThan(0);
  });

  test("hard-degraded + retries exhausted → fail-open with overall_degraded=true", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({ modalities: [{ modality: "text", probability: 0.5 }] }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "x", origin_code: "OH", content_type: "text" },
    });
    for (let i = 0; i <= PC.PRESCAN_WORKER.MAX_RETRIES_ON_DEGRADED; i++) {
      clock.advance(PC.PRESCAN_WORKER.CLAIM_TIMEOUT_MS + 1);
      await worker.tick();
    }
    expect(submitter.txs).toHaveLength(1);
    const tx = submitter.txs[0];
    expect(tx.data.failed).toBe(true);
    // probability=0.5 is the canonical "no signal" neutral; 0 would have
    // implied "definitely human." overall_degraded=true surfaces the
    // placeholder so downstream doesn't treat it as a real verdict.
    expect(tx.data.probability).toBe(0.5);
    expect(tx.data.overall_degraded).toBe(true);
    // Tier + flagged are derived via tierFromProbability(0.5) so the
    // schema's tier-vs-probability consistency check passes regardless
    // of threshold tuning. We don't pin the exact tier here.
    expect(["low", "elevated"]).toContain(tx.data.tier);
    expect(tx.data.flagged).toBe(false);
    expect(tx.data.failure_reason).toMatch(/hard_degraded_after_retries/);
    expect(jobs.getByCtid(CTID).status).toBe("failed");
  });

  test("hard-degraded fail-open preserves classifier's probability when a non-hard modality contributed", async () => {
    // Mixed result: clean text (0.42) + hard-degraded image (error). The
    // aggregator's overall_hard_degraded=true (image is hard) triggers the
    // retry path, but the aggregator's probability comes from the working
    // text modality. After retries exhaust, fail-open must NOT overwrite
    // that real number with 0.5 — the classifier did give us something
    // usable. 0.5 is reserved for the case where the classifier produced
    // no usable signal at all.
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({
        modalities: [
          { modality: "text", probability: 0.42 },
          { modality: "image", probability: 0.5, error: "no_signals_produced_a_result" },
        ],
      }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "hi", origin_code: "OH", content_type: "multi" },
    });
    for (let i = 0; i <= PC.PRESCAN_WORKER.MAX_RETRIES_ON_DEGRADED; i++) {
      clock.advance(PC.PRESCAN_WORKER.CLAIM_TIMEOUT_MS + 1);
      await worker.tick();
    }
    expect(submitter.txs).toHaveLength(1);
    const tx = submitter.txs[0];
    expect(tx.data.failed).toBe(true);
    expect(tx.data.overall_degraded).toBe(true);
    // The clean text modality's contribution survives the fail-open; we
    // do not assert the exact number (it depends on weights) but it must
    // not be the no-signal neutral 0.5 — that would be the failure value.
    expect(tx.data.probability).not.toBe(0.5);
    expect(Number.isFinite(tx.data.probability)).toBe(true);
  });

  test("soft-degraded (disagreement_override) → ships real probability through with overall_degraded=true, no retry", async () => {
    // Live reproducer: classifier returned prob=0.2113 with
    // disagreement_override flagged (statistical provider skipped because
    // text was too short to score). Same input → same response on every
    // retry, so the worker must record the classifier's honest
    // low-confidence answer instead of burning the retry budget.
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({
        modalities: [{
          modality: "text",
          probability: 0.2113,
          features_used: ["provider_ensemble", "disagreement_override"],
        }],
      }),
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "short", origin_code: "OH", content_type: "text" },
    });
    await worker.tick();
    expect(submitter.txs).toHaveLength(1);
    const tx = submitter.txs[0];
    expect(tx.data.failed).toBe(false);
    expect(tx.data.flagged).toBe(false);
    expect(tx.data.probability).toBeCloseTo(0.2113, 6);
    expect(tx.data.tier).toBe("low");
    expect(tx.data.overall_degraded).toBe(true);
    expect(jobs.getByCtid(CTID)).toBeNull();   // success deletes the row (retention fix)
  });
});

// ── tick — hard error path ────────────────────────────────────────────────
describe("tick — hard error handling", () => {
  test("classifier throws → release for retry", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => { throw new Error("ECONNREFUSED"); },
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "x", origin_code: "OH", content_type: "text" },
    });
    await worker.tick();
    expect(submitter.txs).toHaveLength(0);
    const job = jobs.getByCtid(CTID);
    expect(job.status).toBe("queued");
    expect(job.retries).toBe(1);
    expect(job.last_error).toBe("ECONNREFUSED");
  });

  test("hard error + retries exhausted → fail-open", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => { throw new Error("ECONNREFUSED"); },
    });
    jobs.enqueue({
      ctid: CTID,
      payload: { text: "x", origin_code: "OH", content_type: "text" },
    });
    for (let i = 0; i <= PC.PRESCAN_WORKER.MAX_RETRIES_ON_ERROR; i++) {
      clock.advance(PC.PRESCAN_WORKER.CLAIM_TIMEOUT_MS + 1);
      await worker.tick();
    }
    expect(submitter.txs).toHaveLength(1);
    expect(submitter.txs[0].data.failed).toBe(true);
    expect(submitter.txs[0].data.failure_reason).toMatch(/error_after_retries/);
  });
});

// ── tick — unhandled-exception path emits fail-open ───────────────────────
// ── tick — TIP_DEV_FORCE_PRESCAN_TIER short-circuit ──────────────────────
describe("tick — dev-forced tier short-circuits classifier", () => {
  // Dev-only knob: skip the classifier entirely and produce a forced verdict
  // via preScanContent. Used to iterate on prescan-review UI without depending
  // on classifier flagging behavior. NODE_ENV gate is inside the helper.

  const originalEnvForce = process.env.TIP_DEV_FORCE_PRESCAN_TIER;
  const originalNodeEnv = process.env.NODE_ENV;
  beforeEach(() => { process.env.NODE_ENV = "development"; });
  afterEach(() => {
    if (originalEnvForce === undefined) delete process.env.TIP_DEV_FORCE_PRESCAN_TIER;
    else process.env.TIP_DEV_FORCE_PRESCAN_TIER = originalEnvForce;
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
  });

  test("TIP_DEV_FORCE_PRESCAN_TIER=high on OH → emits tier=high without calling classifier", async () => {
    process.env.TIP_DEV_FORCE_PRESCAN_TIER = "high";
    const clock = makeClock();
    let classifierCallCount = 0;
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => { classifierCallCount++; return R({ modalities: [{ modality: "text", probability: 0.1 }] }); },
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "doesn't matter", origin_code: "OH", content_type: "text" } });
    await worker.tick();
    expect(classifierCallCount).toBe(0);             // classifier was NOT called
    expect(submitter.txs).toHaveLength(1);
    expect(submitter.txs[0].data.tier).toBe("high");
    expect(submitter.txs[0].data.flagged).toBe(true);
    expect(submitter.txs[0].data.classifier_providers_used).toBe("dev_forced_tier");
    expect(submitter.txs[0].data.failed).toBe(false);
    expect(jobs.getByCtid(CTID)).toBeNull();   // success deletes the row (retention fix)
  });

  test("TIP_DEV_FORCE_PRESCAN_TIER=high on AG (non-eligible) → falls through to normal classifier path", async () => {
    process.env.TIP_DEV_FORCE_PRESCAN_TIER = "high";
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({ skipped: true }),
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "self-disclosed", origin_code: "AG", content_type: "text" } });
    await worker.tick();
    // Dev-force only applies to OH/AA; AG takes the locally-skipped path.
    expect(submitter.txs).toHaveLength(1);
    expect(submitter.txs[0].data.tier).not.toBe("high");
    expect(submitter.txs[0].data.classifier_providers_used).toMatch(/skipped/);
  });

  test("TIP_DEV_FORCE_PRESCAN_TIER unset → normal classifier path runs", async () => {
    delete process.env.TIP_DEV_FORCE_PRESCAN_TIER;
    const clock = makeClock();
    let classifierCallCount = 0;
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => { classifierCallCount++; return R({ modalities: [{ modality: "text", probability: 0.1 }] }); },
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "long enough", origin_code: "OH", content_type: "text" } });
    await worker.tick();
    expect(classifierCallCount).toBe(1);             // classifier WAS called
    expect(submitter.txs[0].data.classifier_providers_used).not.toBe("dev_forced_tier");
  });
});

describe("tick — unexpected errors → fail-open (not just markFailed)", () => {
  // The worker's catch handlers previously called jobs.markFailed without
  // submitting any tx, leaving the chain in PENDING_PRESCAN until the
  // cross-node trigger fired at FAIL_OPEN_AFTER_MS. They now emit a
  // fail-open immediately so the local queue and chain agree.

  test("payload-not-parseable → fail-open emitted", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({ modalities: [] }),
    });
    // Stub claim() to hand back a job with a non-object payload — simulates
    // corrupted queue data that survived the decode step in prescan-jobs.
    jobs.claim = () => ({
      job_id: "pj_corrupt_test",
      ctid: CTID,
      payload: "not-an-object-payload",
      retries: 0,
    });
    await worker.tick();
    expect(submitter.txs).toHaveLength(1);
    expect(submitter.txs[0].tx_type).toBe(TX_TYPES.PRESCAN_COMPLETED);
    expect(submitter.txs[0].data.failed).toBe(true);
    expect(submitter.txs[0].data.failure_reason).toBe("payload_not_parseable");
  });

  test("unhandled error in processing → fail-open emitted (tick path)", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      // Throw a non-Error to bypass _handleHardFailure's normal retry path —
      // simulates a programmer bug that escapes _processJob.
      classifierHandler: () => R({ modalities: [{ modality: "text", probability: 0.7 }] }),
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "x", origin_code: "OH", content_type: "text" } });

    // Patch jobs.markDone to throw — this simulates an unexpected error
    // that escapes _processJob's normal retry/fail-open accounting.
    const originalMarkDone = jobs.markDone;
    jobs.markDone = () => { throw new Error("simulated post-classification crash"); };
    try {
      const result = await worker.tick();
      expect(result.outcome).toBe("crashed");
    } finally {
      jobs.markDone = originalMarkDone;
    }

    // First tx is the success verdict submitted before markDone threw;
    // second is the fail-open emitted by the catch handler.
    const failOpens = submitter.txs.filter(tx => tx?.data?.failed === true);
    expect(failOpens).toHaveLength(1);
    expect(failOpens[0].data.failure_reason).toMatch(/worker_crash/);
  });
});

// ── tick — empty queue ────────────────────────────────────────────────────
describe("tick — idle", () => {
  test("returns worked:false when no jobs available", async () => {
    const clock = makeClock();
    const { worker } = await setup({
      now: clock.now,
      classifierHandler: () => R({ modalities: [{ modality: "text", probability: 0.1 }] }),
    });
    const r = await worker.tick();
    expect(r).toEqual({ worked: false });
  });
});

describe("run — concurrency", () => {
  test("processes jobs in parallel up to opts.concurrency", async () => {
    const clock = makeClock();
    // Each classifier call resolves only when we let it. Tracks in-flight
    // count at the moment the classifier was entered — high water mark
    // proves we ran more than one at the same time.
    let inFlight = 0;
    let peakInFlight = 0;
    const pending = [];
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: () => new Promise(resolve => {
        inFlight += 1;
        peakInFlight = Math.max(peakInFlight, inFlight);
        pending.push(() => {
          inFlight -= 1;
          resolve(R({ modalities: [{ modality: "text", probability: 0.1 }] }));
        });
      }),
    });

    // Enqueue 5 jobs
    for (let i = 0; i < 5; i++) {
      jobs.enqueue({
        ctid: `tip://c/OH-${String(i).padStart(14, "0")}-0001`,
        payload: { text: `job ${i}`, origin_code: "OH", content_type: "text" },
      });
    }

    // Start the loop in the background with concurrency=3
    const runPromise = worker.run({ concurrency: 3 });

    // Wait briefly for the loop to claim and dispatch the first batch
    await new Promise(r => setTimeout(r, 50));
    expect(inFlight).toBe(3);
    expect(peakInFlight).toBe(3);

    // Resolve all 5 classifier calls so the loop can drain
    while (pending.length > 0 || inFlight > 0) {
      const r = pending.shift();
      if (r) r();
      await new Promise(r => setTimeout(r, 10));
    }

    worker.stop();
    await runPromise;

    expect(submitter.txs).toHaveLength(5);
    expect(peakInFlight).toBe(3);
  });

  test("reads concurrency from TIP_PRESCAN_CONCURRENCY env when opts.concurrency unset", async () => {
    const saved = process.env.TIP_PRESCAN_CONCURRENCY;
    process.env.TIP_PRESCAN_CONCURRENCY = "2";
    try {
      const clock = makeClock();
      let inFlight = 0;
      let peakInFlight = 0;
      const pending = [];
      const { jobs, worker, submitter } = await setup({
        now: clock.now,
        classifierHandler: () => new Promise(resolve => {
          inFlight += 1;
          peakInFlight = Math.max(peakInFlight, inFlight);
          pending.push(() => { inFlight -= 1; resolve(R({ modalities: [{ modality: "text", probability: 0.1 }] })); });
        }),
      });
      for (let i = 0; i < 4; i++) {
        jobs.enqueue({
          ctid: `tip://c/OH-${String(i).padStart(14, "e")}-0002`,
          payload: { text: `j${i}`, origin_code: "OH", content_type: "text" },
        });
      }
      const runPromise = worker.run();
      await new Promise(r => setTimeout(r, 50));
      expect(peakInFlight).toBe(2);    // env says 2
      while (pending.length > 0 || inFlight > 0) {
        pending.shift()?.();
        await new Promise(r => setTimeout(r, 10));
      }
      worker.stop();
      await runPromise;
      expect(submitter.txs).toHaveLength(4);
    } finally {
      if (saved === undefined) delete process.env.TIP_PRESCAN_CONCURRENCY;
      else process.env.TIP_PRESCAN_CONCURRENCY = saved;
    }
  });

  test("default concurrency = 1 (sequential — back-compat)", async () => {
    const clock = makeClock();
    let inFlight = 0;
    let peakInFlight = 0;
    const pending = [];
    const { jobs, worker, submitter } = await setup({
      now: clock.now,
      classifierHandler: () => new Promise(resolve => {
        inFlight += 1;
        peakInFlight = Math.max(peakInFlight, inFlight);
        pending.push(() => { inFlight -= 1; resolve(R({ modalities: [{ modality: "text", probability: 0.1 }] })); });
      }),
    });
    for (let i = 0; i < 3; i++) {
      jobs.enqueue({
        ctid: `tip://c/OH-${String(i).padStart(14, "d")}-0003`,
        payload: { text: `s${i}`, origin_code: "OH", content_type: "text" },
      });
    }
    const runPromise = worker.run();   // no opts, no env → defaults to 1
    await new Promise(r => setTimeout(r, 50));
    expect(peakInFlight).toBe(1);
    while (pending.length > 0 || inFlight > 0) {
      pending.shift()?.();
      await new Promise(r => setTimeout(r, 10));
    }
    worker.stop();
    await runPromise;
    expect(submitter.txs).toHaveLength(3);
  });

  test("stop() drains in-flight jobs before returning", async () => {
    const clock = makeClock();
    let resolveFn;
    const classifierPromise = new Promise(resolve => { resolveFn = resolve; });
    const { jobs, worker, submitter } = await setup({
      now: clock.now,
      classifierHandler: () => classifierPromise.then(() =>
        R({ modalities: [{ modality: "text", probability: 0.1 }] })),
    });
    jobs.enqueue({
      ctid: "tip://c/OH-drain000000000-0004",
      payload: { text: "drain", origin_code: "OH", content_type: "text" },
    });
    const runPromise = worker.run({ concurrency: 2 });
    await new Promise(r => setTimeout(r, 50));
    worker.stop();
    // Submission hasn't happened yet — classifier still hanging
    expect(submitter.txs).toHaveLength(0);
    resolveFn();
    await runPromise;
    // After run() resolves, the in-flight job has settled and emitted
    expect(submitter.txs).toHaveLength(1);
  });
});

// ── documents: never sent to the classifier, recorded as not scanned ─────
describe("tick: documents are not scanned", () => {
  const prescanCompletedSchema = require(path.resolve(__dirname, "../../src/schemas/prescan-completed"));
  const PDF = "application/pdf";
  const DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
  const MID_DOC = "d".repeat(64);
  const MID_IMG = "a".repeat(64);
  const NOT_SCANNED = { probability: null, provider: "document_not_scanned" };

  test("text + document → text-only classifier call, real verdict, document marked not scanned", async () => {
    const clock = makeClock();
    const calls = [];
    const mediaService = makeMediaService({});
    const { dag, jobs, submitter, worker } = await setup({
      now: clock.now,
      mediaService,
      classifierHandler: (args) => { calls.push(args); return R({ modalities: [{ modality: "text", probability: 0.2 }] }); },
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "Quarterly report", origin_code: "OH", content_type: "text", media: [{ media_id: MID_DOC, mime: PDF }] } });
    await worker.tick();
    expect(calls).toHaveLength(1);
    expect(calls[0].files).toBeUndefined();
    const tx = submitter.txs[0];
    expect(tx.data.failed).toBe(false);
    expect(tx.data.overall_degraded).toBe(false);
    expect(tx.data.probability).toBe(0.2);
    expect(tx.data.media_results).toEqual([{ media_id: MID_DOC, mime: PDF, ...NOT_SCANNED }]);
    // Any node, old or new, accepts it at commit.
    expect(prescanCompletedSchema.verifyTx(tx, dag)).toEqual({ ok: true });
  });

  test("image + document → only the image goes in files[]; both appear in media_results", async () => {
    const clock = makeClock();
    let lastArgs = null;
    const mediaService = makeMediaService({ [MID_IMG]: { base64: "b64", mime: "image/png" } });
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      mediaService,
      classifierHandler: (args) => {
        lastArgs = args;
        return R({ modalities: [{ modality: "text", probability: 0.1 }, { modality: "image", probability: 0.7, media_id: MID_IMG }] });
      },
    });
    jobs.enqueue({ ctid: CTID, payload: {
      text: "cover", origin_code: "OH", content_type: "image",
      media: [{ media_id: MID_IMG, mime: "image/png" }, { media_id: MID_DOC, mime: DOCX }],
    } });
    await worker.tick();
    expect(lastArgs.files.map(f => f.media_id)).toEqual([MID_IMG]);
    expect(submitter.txs[0].data.media_results).toEqual([
      { media_id: MID_IMG, mime: "image/png", probability: 0.7, provider: "ensemble(ollama,statistical,heuristic)" },
      { media_id: MID_DOC, mime: DOCX, ...NOT_SCANNED },
    ]);
  });

  test("document only, no text → no classifier call, clean skipped verdict, not flagged", async () => {
    const clock = makeClock();
    let called = 0;
    const { dag, jobs, submitter, worker } = await setup({
      now: clock.now,
      mediaService: makeMediaService({}),
      classifierHandler: () => { called += 1; return R({}); },
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "  ", origin_code: "OH", content_type: "text", media: [{ media_id: MID_DOC, mime: PDF }] } });
    await worker.tick();
    expect(called).toBe(0);
    const d = submitter.txs[0].data;
    expect(d).toMatchObject({
      probability: 0.5, flagged: false, overall_degraded: false, failed: false,
      classifier_providers_used: "document_not_scanned",
      media_results: [{ media_id: MID_DOC, mime: PDF, ...NOT_SCANNED }],
    });
    expect(prescanCompletedSchema.verifyTx(submitter.txs[0], dag)).toEqual({ ok: true });
  });
});

// ── email: never sent to the classifier, completes like a skipped origin ──
describe("tick: email registrations are not scanned", () => {
  const prescanCompletedSchema = require(path.resolve(__dirname, "../../src/schemas/prescan-completed"));
  // Fields that legitimately differ between two otherwise identical verdicts.
  const shape = ({ ctid, completed_at, ...rest }) => rest;

  test("email job → no classifier call, the non-OH skipped verdict, job done", async () => {
    const clock = makeClock();
    const calls = [];
    const { dag, jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: (args) => { calls.push(args); return R({ modalities: [{ modality: "text", probability: 0.99 }] }); },
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "", email: true, origin_code: "OH", content_type: "text" } });
    const r = await worker.tick();
    expect(r.outcome).toBe("completed");
    expect(calls).toHaveLength(0);
    expect(submitter.txs).toHaveLength(1);
    const d = submitter.txs[0].data;
    expect(d).toMatchObject({
      ctid: CTID, probability: 0.5, tier: "low", flagged: false,
      overall_degraded: false, failed: false, failure_reason: null,
      modality_results: [], media_results: [],
      classifier_providers_used: "skipped_locally", classifier_version: "n/a",
      content_type: "text",
    });
    expect(prescanCompletedSchema.verifyTx(submitter.txs[0], dag)).toEqual({ ok: true });
    expect(jobs.getByCtid(CTID)).toBeNull(); // done, nothing left for a retry or the failover trigger
  });

  test("a page signed on the signer's own site → no classifier call, the same skipped verdict, job done", async () => {
    const clock = makeClock();
    const calls = [];
    const { dag, jobs, submitter, worker } = await setup({
      now: clock.now,
      classifierHandler: (args) => { calls.push(args); return R({ modalities: [{ modality: "text", probability: 0.99 }] }); },
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "", site_page: true, origin_code: "OH", content_type: "text" } });
    expect((await worker.tick()).outcome).toBe("completed");
    expect(calls).toHaveLength(0);
    expect(submitter.txs[0].data).toMatchObject({
      ctid: CTID, probability: 0.5, tier: "low", flagged: false, failed: false,
      modality_results: [], classifier_providers_used: "skipped_locally",
    });
    expect(prescanCompletedSchema.verifyTx(submitter.txs[0], dag)).toEqual({ ok: true });
    expect(jobs.getByCtid(CTID)).toBeNull();
  });

  test("a verdict the busy node refuses (503) puts the job back instead of failing it; the next run completes it", async () => {
    const clock = makeClock();
    const { jobs, submitter, worker } = await setup({ now: clock.now, classifierHandler: () => R({ modalities: [] }) });
    jobs.enqueue({ ctid: CTID, payload: { text: "", site_page: true, origin_code: "OH", content_type: "text" } });
    submitter.busyFor = 1;
    expect((await worker.tick()).outcome).toBe("deferred");
    expect(submitter.txs).toHaveLength(0);
    expect(jobs.getByCtid(CTID)).toEqual(expect.objectContaining({ status: "queued", last_error: "Transaction not accepted: persistence_backpressure" }));
    expect((await worker.tick()).worked).toBe(false);   // waits out the retry pause
    clock.advance(60_000);
    expect((await worker.tick()).outcome).toBe("completed");
    expect(submitter.txs[0].data).toMatchObject({ ctid: CTID, failed: false, classifier_providers_used: "skipped_locally" });
    expect(jobs.getByCtid(CTID)).toBeNull();
  });

  test("email verdict has exactly the shape of a locally-skipped non-OH verdict", async () => {
    const run = async (payload) => {
      const clock = makeClock();
      const { jobs, submitter, worker } = await setup({
        now: clock.now,
        classifierHandler: (args) => (args.originCode === "OH" ? R({ modalities: [{ modality: "text", probability: 0.1 }] }) : R({ skipped: true })),
      });
      jobs.enqueue({ ctid: CTID, payload });
      await worker.tick();
      return submitter.txs[0].data;
    };
    const skipped = await run({ text: "x", origin_code: "AG", content_type: "text" });
    const email = await run({ text: "", email: true, origin_code: "OH", content_type: "text" });
    expect(Object.keys(email).sort()).toEqual(Object.keys(skipped).sort());
    expect(shape(email)).toEqual(shape(skipped));
  });

  test("an email job is never retried, even with a classifier that would fail", async () => {
    const clock = makeClock();
    let called = 0;
    const { jobs, submitter, worker } = await setup({
      now: clock.now,
      maxBacklog: 1_000_000, // below the cap a failing call would be re-queued
      classifierHandler: () => { called += 1; throw new Error("classifier down"); },
    });
    jobs.enqueue({ ctid: CTID, payload: { text: "", email: true, origin_code: "OH", content_type: "text" } });
    await worker.tick();
    expect(called).toBe(0);
    expect(submitter.txs).toHaveLength(1);
    expect(submitter.txs[0].data.failed).toBe(false);
    expect(jobs.getByCtid(CTID)).toBeNull();
  });
});
