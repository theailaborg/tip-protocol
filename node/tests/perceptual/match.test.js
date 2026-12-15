"use strict";
const { PROFILE: TEXT_PROFILE } = require("tip-content-fingerprint/src/text/constants"); // dynamic: text profile follows the lib

const { MemoryStore, SQLiteStore } = require("../../src/dag");
const { ingestFingerprint } = require("../../src/perceptual/ingest");
const { matchText, matchImage, matchVideo, matchAudio } = require("../../src/perceptual/matcher");

// ── text ───────────────────────────────────────────────────────────────────
const mkText = (vals) => ({ profile: TEXT_PROFILE, kind: "text", tier: "char", shingle: "char-5", shingles: 100, minhash: vals });
const A = Array.from({ length: 128 }, (_, i) => (i * 7 + 13) % 100000);
const NEAR = A.map((v, i) => (i < 10 ? v + 1 : v)); // ~10/128 changed -> Jaccard ~0.92, shares bands
const FAR = A.map((v) => v + 500000);                // shares no band -> Jaccard 0

async function exerciseText(dag) {
  await ingestFingerprint(dag, mkText(A), { ctid: "OH-A" });
  const hits = await matchText(dag, mkText(NEAR));
  expect(hits.map((h) => h.ctid)).toContain("OH-A");
  expect(hits.find((h) => h.ctid === "OH-A").similarity).toBeGreaterThan(0.8);
  expect((await matchText(dag, mkText(FAR))).find((h) => h.ctid === "OH-A")).toBeUndefined();
  expect((await matchText(dag, mkText(A), { excludeCtid: "OH-A" })).find((h) => h.ctid === "OH-A")).toBeUndefined();
}

// ── image ──────────────────────────────────────────────────────────────────
const mkImg = (pdq, quality = 95) => ({ profile: "cf-image-1", kind: "image", pdq, quality });
const PDQ = "ab".repeat(32);            // 64-hex (256-bit)
const PDQ_NEAR = "cd" + PDQ.slice(2);   // chunk 0 changed (~6 bits) -> shares chunks 1..15
const PDQ_FAR = "54".repeat(32);        // every byte differs -> Hamming 256, shares no chunk

async function exerciseImage(dag) {
  await ingestFingerprint(dag, mkImg(PDQ), { ctid: "OH-img" });
  const hits = await matchImage(dag, mkImg(PDQ_NEAR, 90));
  expect(hits.map((h) => h.ctid)).toContain("OH-img");
  expect(hits.find((h) => h.ctid === "OH-img").distance).toBeLessThanOrEqual(31);
  expect((await matchImage(dag, mkImg(PDQ_FAR, 90))).find((h) => h.ctid === "OH-img")).toBeUndefined();
  expect((await matchImage(dag, mkImg(PDQ), { excludeCtid: "OH-img" })).find((h) => h.ctid === "OH-img")).toBeUndefined();
  expect((await matchImage(dag, mkImg(PDQ), { skip: (c) => c === "OH-img" })).find((h) => h.ctid === "OH-img")).toBeUndefined();
}

// More stored codes than MAX_CHUNK_ROWS share the query's chunk 1 and nothing else near it:
// that chunk is left out of the lookup, and the real near-copy is still found by the others.
async function exerciseImageCrowded(dag) {
  const { IMAGE_MATCH } = require("../../../shared/constants");
  const nodeCrypto = require("crypto");
  await ingestFingerprint(dag, mkImg(PDQ), { ctid: "OH-img" });
  for (let n = 0; n <= IMAGE_MATCH.MAX_CHUNK_ROWS; n++) {
    const far = nodeCrypto.createHash("sha256").update(`crowd-${n}`).digest("hex");
    await ingestFingerprint(dag, mkImg(far.slice(0, 4) + PDQ.slice(4, 8) + far.slice(8)), { ctid: `OH-crowd-${n}` });
  }
  const asked = [];
  const spying = new Proxy(dag, {
    get(t, k) {
      if (k === "findPhashCandidates") return async (...a) => { const rows = await t.findPhashCandidates(...a); asked.push({ keys: a[2], rows: rows.length }); return rows; };
      const v = t[k];
      return typeof v === "function" ? v.bind(t) : v;
    },
  });
  const hits = await matchImage(spying, mkImg(PDQ_NEAR, 90));
  expect(hits.map((h) => h.ctid)).toEqual(["OH-img"]);
  expect(asked).toHaveLength(1);
  expect(asked[0].keys[1]).toEqual([]);
  expect(asked[0].keys.filter((k) => k.length)).toHaveLength(15);
  expect(asked[0].rows).toBeLessThan(100);
}

// ── video ──────────────────────────────────────────────────────────────────
const vframe = (pdq, i, q = 80) => ({ frame: i, timestamp: i + 0.5, pdq, quality: q });
const A_PDQS = ["11", "22", "33", "44"].map((b) => b.repeat(32)); // 4 frames, 64-hex each
const videoA = { profile: "cf-video-1", kind: "video", features: A_PDQS.map((p, i) => vframe(p, i)) };
// re-encode: flip 1 bit in each frame's first byte -> per-frame Hamming 1 (< 31), shares chunks
const flip1 = (hex) => (parseInt(hex.slice(0, 2), 16) ^ 1).toString(16).padStart(2, "0") + hex.slice(2);
const videoNear = { profile: "cf-video-1", kind: "video", features: A_PDQS.map((p, i) => vframe(flip1(p), i)) };
// unrelated: every byte differs, shares no chunk
const videoFar = { profile: "cf-video-1", kind: "video", features: ["ab", "cd", "ef", "9a"].map((b, i) => vframe(b.repeat(32), i)) };

async function exerciseVideo(dag) {
  await ingestFingerprint(dag, videoA, { ctid: "OH-vid" });
  const hits = await matchVideo(dag, videoNear);
  expect(hits.map((h) => h.ctid)).toContain("OH-vid");
  expect(hits.find((h) => h.ctid === "OH-vid").targetMatchPct).toBeGreaterThanOrEqual(80);
  expect((await matchVideo(dag, videoFar)).find((h) => h.ctid === "OH-vid")).toBeUndefined();
  expect((await matchVideo(dag, videoA, { excludeCtid: "OH-vid" })).find((h) => h.ctid === "OH-vid")).toBeUndefined();
}

// ── video: bounded matcher ─────────────────────────────────────────────────
const longVid = (mut) => ({
  profile: "cf-video-1", kind: "video",
  features: Array.from({ length: 300 }, (_, i) => vframe(mut(A_PDQS[i % 4]), i)),
});

async function exerciseVideoBounded(dag) {
  await ingestFingerprint(dag, longVid((p) => p), { ctid: "OH-vid-long" });
  let calls = 0;
  const counting = new Proxy(dag, {
    get(t, k) {
      if (k === "findPhashCandidates") return (...a) => { calls += 1; return t.findPhashCandidates(...a); };
      const v = t[k];
      return typeof v === "function" ? v.bind(t) : v;
    },
  });
  const hits = await matchVideo(counting, longVid(flip1));
  expect(calls).toBe(1); // one batched candidate query for all probe frames
  const hit = hits.find((h) => h.ctid === "OH-vid-long");
  expect(hit).toBeDefined();
  expect(hit.targetMatchPct).toBeGreaterThanOrEqual(80);
  // candidate cap honored
  const capped = await matchVideo(dag, longVid(flip1), { maxCandidates: 1 });
  expect(capped.length).toBeLessThanOrEqual(1);
  expect(capped[0] && capped[0].ctid).toBe("OH-vid-long");
  // sampled scoring still identifies the duplicate at full coverage
  const sampled = await matchVideo(dag, longVid(flip1), { scoreFrames: 50 });
  const sh = sampled.find((h) => h.ctid === "OH-vid-long");
  expect(sh).toBeDefined();
  expect(sh.targetMatchPct).toBeGreaterThanOrEqual(80);
  // probe subsampling still excludes unrelated content
  const far = { profile: "cf-video-1", kind: "video", features: Array.from({ length: 300 }, (_, i) => vframe("54".repeat(32), i)) };
  expect((await matchVideo(dag, far)).find((h) => h.ctid === "OH-vid-long")).toBeUndefined();
}

// ── video: crowded index ──────────────────────────────────────────────────
// Decoy frames share chunk 0 with a clip frame (a candidate-gen hit) but are
// Hamming 240 away: a long unrelated video whose raw chunk hits out-number a
// short clip's frames must not push the clip's true copies out of the cap.
const decoy = (pdq) => pdq.slice(0, 4) + (255 - parseInt(pdq.slice(0, 2), 16)).toString(16).padStart(2, "0").repeat(30);
const decoyVid = () => ({
  profile: "cf-video-1", kind: "video",
  features: Array.from({ length: 1000 }, (_, i) => vframe(decoy(A_PDQS[i % 4]), i)),
});

async function exerciseVideoCrowdedIndex(dag) {
  for (const c of ["OH-copy-1", "OH-copy-2", "OH-copy-3"]) await ingestFingerprint(dag, longVid((p) => p), { ctid: c });
  for (const d of ["AG-decoy-1", "AG-decoy-2"]) await ingestFingerprint(dag, decoyVid(), { ctid: d });

  const hits = await matchVideo(dag, longVid(flip1));
  expect(hits.map((h) => h.ctid).sort()).toEqual(["OH-copy-1", "OH-copy-2", "OH-copy-3"]);
  for (const h of hits) expect(h.targetMatchPct).toBe(100);
  // a cap smaller than the decoy count still scores the verified copies, in ctid order
  const capped = await matchVideo(dag, longVid(flip1), { maxCandidates: 2 });
  expect(capped.map((h) => h.ctid)).toEqual(["OH-copy-1", "OH-copy-2"]);
  // the decoys only match each other, never the clip copies
  expect((await matchVideo(dag, decoyVid(), { excludeCtid: "AG-decoy-1" })).map((h) => h.ctid)).toEqual(["AG-decoy-2"]);
}

// ── video: sampled scoring needs frame order ──────────────────────────────
// Every frame distinct and far from every other, so the sampled coverage only
// holds when both samples land on the same instants: rows ingested in a
// scrambled order must still come back from the store in frame order.
const crypto = require("crypto");
const distinctVid = (mut, order) => ({
  profile: "cf-video-1", kind: "video",
  features: order.map((i) => vframe(mut(crypto.createHash("sha256").update(`frame-${i}`).digest("hex")), i)),
});

async function exerciseVideoFrameOrder(dag) {
  const n = 300;
  const scrambled = Array.from({ length: n }, (_, i) => (i * 173) % n); // 173 coprime with 300: a permutation
  await ingestFingerprint(dag, distinctVid((p) => p, scrambled), { ctid: "OH-vid-scrambled" });
  const rows = await dag.getPhashCodesByCtid("OH-vid-scrambled");
  expect(rows.map((r) => r.frame)).toEqual(Array.from({ length: n }, (_, i) => i));
  const inOrder = Array.from({ length: n }, (_, i) => i);
  const hit = (await matchVideo(dag, distinctVid(flip1, inOrder), { scoreFrames: 50 })).find((h) => h.ctid === "OH-vid-scrambled");
  expect(hit).toBeDefined();
  expect(hit.targetMatchPct).toBe(100);
  expect(hit.queryMatchPct).toBe(100);
}

// ── audio ──────────────────────────────────────────────────────────────────
const mkAudio = (landmarks, landmarkCount) => ({
  profile: "cf-audio-landmark-1", kind: "audio",
  landmarkCount: landmarkCount != null ? landmarkCount : landmarks.length, landmarks,
});
const audioBase = Array.from({ length: 50 }, (_, i) => ({ hash: 1000 + i, t: i })); // 50 distinct landmarks
const audioClip = mkAudio(audioBase);
// query = a later sub-clip (frames 10..49 of the same source, its clock reset to 0):
// shares 40 landmarks, all at a constant +10 offset -> one tall histogram bin
const audioNear = mkAudio(audioBase.slice(10).map((lm, j) => ({ hash: lm.hash, t: j })));
const audioFar = mkAudio(audioBase.map((lm) => ({ hash: lm.hash + 999999, t: lm.t }))); // shares no hash

async function exerciseAudio(dag) {
  await ingestFingerprint(dag, audioClip, { ctid: "OH-aud" });
  const hits = await matchAudio(dag, audioNear);
  expect(hits.map((h) => h.ctid)).toContain("OH-aud");
  const hit = hits.find((h) => h.ctid === "OH-aud");
  expect(hit.score).toBeGreaterThanOrEqual(10);
  expect(hit.offset).toBe(10); // constant query->target time shift
  expect((await matchAudio(dag, audioFar)).find((h) => h.ctid === "OH-aud")).toBeUndefined();
  expect((await matchAudio(dag, audioClip, { excludeCtid: "OH-aud" })).find((h) => h.ctid === "OH-aud")).toBeUndefined();
}

describe("perceptual matcher", () => {
  describe("text near-duplicate (LSH candidate-gen + Jaccard verify)", () => {
    test("MemoryStore", async () => { await exerciseText(new MemoryStore()); });
    test("SQLiteStore", async () => { const s = new SQLiteStore(":memory:"); await exerciseText(s); s.db.close(); });
  });
  describe("image near-duplicate (MIH candidate-gen + Hamming verify)", () => {
    test("MemoryStore", async () => { await exerciseImage(new MemoryStore()); });
    test("SQLiteStore", async () => { const s = new SQLiteStore(":memory:"); await exerciseImage(s); s.db.close(); });
  });
  describe("image lookup leaves out crowded chunks", () => {
    test("MemoryStore", async () => { await exerciseImageCrowded(new MemoryStore()); });
    test("SQLiteStore", async () => { const s = new SQLiteStore(":memory:"); await exerciseImageCrowded(s); s.db.close(); });
  });
  describe("video near-duplicate (per-frame MIH + bidirectional overlap)", () => {
    test("MemoryStore", async () => { await exerciseVideo(new MemoryStore()); });
    test("SQLiteStore", async () => { const s = new SQLiteStore(":memory:"); await exerciseVideo(s); s.db.close(); });
  });
  describe("video matcher is bounded (batched candidate-gen + probe subsample + candidate cap)", () => {
    test("MemoryStore", async () => { await exerciseVideoBounded(new MemoryStore()); });
    test("SQLiteStore", async () => { const s = new SQLiteStore(":memory:"); await exerciseVideoBounded(s); s.db.close(); });
  });
  describe("video matcher ranks verified probe hits, not raw chunk hits", () => {
    test("MemoryStore", async () => { await exerciseVideoCrowdedIndex(new MemoryStore()); });
    test("SQLiteStore", async () => { const s = new SQLiteStore(":memory:"); await exerciseVideoCrowdedIndex(s); s.db.close(); });
  });
  describe("video sampled scoring reads frames in order", () => {
    test("MemoryStore", async () => { await exerciseVideoFrameOrder(new MemoryStore()); });
    test("SQLiteStore", async () => { const s = new SQLiteStore(":memory:"); await exerciseVideoFrameOrder(s); s.db.close(); });
  });
  describe("audio near-duplicate (landmark inverted-index + offset histogram)", () => {
    test("MemoryStore", async () => { await exerciseAudio(new MemoryStore()); });
    test("SQLiteStore", async () => { const s = new SQLiteStore(":memory:"); await exerciseAudio(s); s.db.close(); });
  });
});
