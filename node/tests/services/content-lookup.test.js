"use strict";

// POST /v1/content/lookup service: "is this file, text or page on the record?"
// Exact answers by file id (media_id) and by whole-record hash; near answers
// from the perceptual index through capped candidate queries. Read-only.

const os = require("os");
const fs = require("fs");
const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, shake256, tipNormalize } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createContentService } = require(path.join(SRC, "services", "content-service"));
const { ingestFingerprint } = require(path.join(SRC, "perceptual", "ingest"));
const { parseLookupRequest, LOOKUP } = require(path.join(SRC, "schemas", "content-lookup"));

beforeAll(async () => { await initCrypto(); });

const T0 = 1767225600000;
const AUTHOR = "tip://id/US-0123456789abcdef";
const OTHER = "tip://id/US-fedcba9876543210";
const hex = (s) => shake256(s);

const PDQ = "ab".repeat(32);
const PDQ_NEAR = "cd" + PDQ.slice(2);
const PDQ_FAR = "54".repeat(32);
const mkImg = (pdq, quality = 95) => ({ profile: "cf-image-1", kind: "image", pdq, quality });

function _service(dbPath = ":memory:") {
  const dag = initDAG({ dbPath });
  const config = { nodeId: "tip://node/n1", mediaLimits: {} };
  const scoring = initScoring(dag, config);
  const contentService = createContentService({ dag, scoring, config, submitTx: () => {} });
  dag.saveIdentity({
    tip_id: AUTHOR, region: "US", public_key: "00", root_public_key: "00", vp_id: "tip://vp/v1",
    verification_tier: "T1", founding: false, status: "active", registered_at: T0, creator_name: "Ada Lovelace",
  });
  return { dag, contentService };
}

function _record(dag, { ctid, author = AUTHOR, mediaIds = [], contentHash, status = "registered", at = T0, parentUrl = null, title = null }) {
  dag.saveContent({
    ctid, origin_code: "OH", cna_version: "CNA-2.2", content_hash: contentHash || hex("content:" + ctid),
    author_tip_id: author, signer_tip_id: author, authors: [{ tip_id: author }],
    status, registered_at: at, registered_urls: [], parent_url: parentUrl,
    media: mediaIds.map((id) => ({ media_id: id, mime: "image/jpeg" })),
    extras: title ? { title } : {},
  });
}

describe.each([
  ["memory (production mirror)", () => ":memory:"],
  ["sqlite", () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tip-lookup-")), "dag.db")],
])("content lookup on %s", (_name, dbPath) => {
  let fx;
  beforeEach(() => { fx = _service(dbPath()); });

  test("a file's own hash finds every live record that carries it, oldest first", async () => {
    const fileA = hex("bytes of photo A");
    _record(fx.dag, { ctid: "OH-0000000000000b-0002", mediaIds: [fileA, hex("other file")], at: T0 + 2000, title: "Second" });
    _record(fx.dag, { ctid: "OH-0000000000000a-0001", mediaIds: [fileA], at: T0 + 1000, title: "First" });
    _record(fx.dag, { ctid: "OH-0000000000000c-0003", mediaIds: [fileA], status: "retracted" });

    const out = await fx.contentService.lookup({ items: [{ exact: fileA }] });
    const it = out.items[0];
    expect(it.exact.map((c) => c.ctid)).toEqual(["OH-0000000000000a-0001", "OH-0000000000000b-0002"]);
    expect(it.exact_total).toBe(2);
    expect(it.exact[0]).toMatchObject({ match: "file", author_name: "Ada Lovelace", title: "First", similarity: { score: 1 } });
    expect(it.near).toEqual([]);
  });

  test("the whole-record hash finds text-only records, never replies or empty text", async () => {
    const h = shake256(tipNormalize("The central bank raised rates on Wednesday."));
    _record(fx.dag, { ctid: "OH-0000000000001a-0001", contentHash: h });
    _record(fx.dag, { ctid: "OH-0000000000001b-0002", contentHash: h, parentUrl: "https://x.com/a/status/1" });
    const out = await fx.contentService.lookup({ items: [{ exact: h }] });
    expect(out.items[0].exact.map((c) => [c.ctid, c.match])).toEqual([["OH-0000000000001a-0001", "content"]]);

    const empty = shake256(tipNormalize(""));
    _record(fx.dag, { ctid: "OH-0000000000001c-0003", contentHash: empty });
    expect((await fx.contentService.lookup({ items: [{ exact: empty }] })).items[0].exact).toEqual([]);
  });

  test("a near copy of a picture is found, an unrelated one is not, and exact beats near", async () => {
    const fileA = hex("photo bytes");
    _record(fx.dag, { ctid: "OH-0000000000002a-0001", mediaIds: [fileA] });
    await ingestFingerprint(fx.dag, mkImg(PDQ), { ctid: "OH-0000000000002a-0001", componentIdx: 0, createdAt: T0 });

    const near = await fx.contentService.lookup({ items: [{ exact: hex("re-encoded bytes"), perceptual: mkImg(PDQ_NEAR, 90) }] });
    expect(near.items[0].exact).toEqual([]);
    expect(near.items[0].near).toHaveLength(1);
    expect(near.items[0].near[0]).toMatchObject({ ctid: "OH-0000000000002a-0001", match: "near", similarity: { modality: "image" } });
    expect(near.items[0].near[0].similarity.distance).toBeLessThanOrEqual(31);

    const far = await fx.contentService.lookup({ items: [{ perceptual: mkImg(PDQ_FAR, 90) }] });
    expect(far.items[0].near).toEqual([]);

    const both = await fx.contentService.lookup({ items: [{ exact: fileA, perceptual: mkImg(PDQ, 95) }] });
    expect(both.items[0].exact.map((c) => c.ctid)).toEqual(["OH-0000000000002a-0001"]);
    expect(both.items[0].near).toEqual([]); // one card per record
  });

  test("near matches leave out retracted records and index rows with no committed record", async () => {
    _record(fx.dag, { ctid: "OH-0000000000003a-0001", status: "retracted" });
    await ingestFingerprint(fx.dag, mkImg(PDQ), { ctid: "OH-0000000000003a-0001", componentIdx: 0, createdAt: T0 });
    await ingestFingerprint(fx.dag, mkImg(PDQ), { ctid: "OH-0000000000003b-0002", componentIdx: 0, createdAt: T0 }); // never committed
    const out = await fx.contentService.lookup({ items: [{ perceptual: mkImg(PDQ_NEAR) }] });
    expect(out.items[0].near).toEqual([]);
  });

  test("a full candidate query is reported as truncated", async () => {
    // More rows sharing a chunk than the image cap allows.
    for (let i = 0; i < LOOKUP.MAX_ROWS.image + 5; i++) {
      const ctid = `OH-${i.toString(16).padStart(14, "0")}-0001`;
      _record(fx.dag, { ctid });
      // Same first 32-bit chunk as the query, the rest far away: candidates, never matches.
      await ingestFingerprint(fx.dag, mkImg(PDQ.slice(0, 8) + "54".repeat(28)), { ctid, componentIdx: 0, createdAt: T0 });
    }
    const out = await fx.contentService.lookup({ items: [{ perceptual: mkImg(PDQ) }] });
    expect(out.items[0].truncated).toBe(true);
    expect(out.items[0].near).toEqual([]);
  }, 60000);

  test("the media index follows edits and deletes", async () => {
    const a = hex("a"); const b = hex("b");
    _record(fx.dag, { ctid: "OH-0000000000004a-0001", mediaIds: [a] });
    expect((await fx.contentService.lookup({ items: [{ exact: a }] })).items[0].exact).toHaveLength(1);
    _record(fx.dag, { ctid: "OH-0000000000004a-0001", mediaIds: [b] });
    expect((await fx.contentService.lookup({ items: [{ exact: a }] })).items[0].exact).toHaveLength(0);
    expect((await fx.contentService.lookup({ items: [{ exact: b }] })).items[0].exact).toHaveLength(1);
  });

  test("limit caps each list", async () => {
    const f = hex("shared file");
    for (let i = 0; i < 4; i++) _record(fx.dag, { ctid: `OH-00000000000050-000${i}`, mediaIds: [f], at: T0 + i });
    const out = await fx.contentService.lookup({ items: [{ exact: f }], limit: 2 });
    expect(out.items[0].exact).toHaveLength(2);
    expect(out.items[0].exact_total).toBe(4);
  });
});

describe("lookup request validation", () => {
  const bad = (body, code) => {
    let err;
    try { parseLookupRequest(body); } catch (e) { err = e; }
    expect(err).toBeDefined();
    expect(err.status || err.statusCode).toBe(400);
    if (code) expect(err.code || err.error).toBe(code);
  };

  test("refuses malformed bodies", () => {
    bad(null);
    bad([]);
    bad({});
    bad({ items: [] });
    bad({ items: Array.from({ length: LOOKUP.MAX_ITEMS + 1 }, () => ({ exact: "a".repeat(64) })) });
    bad({ items: [{}] });
    bad({ items: [{ exact: "A".repeat(64) }] });
    bad({ items: [{ exact: "a".repeat(63) }] });
    bad({ items: [{ exact: "a".repeat(64) }], limit: 0 });
    bad({ items: [{ exact: "a".repeat(64) }], limit: 11 });
    bad({ items: [{ perceptual: { kind: "pdf" } }] });
    bad({ items: [{ perceptual: { kind: "image", profile: "cf-image-1", pdq: "zz".repeat(32) } }] });
    bad({ items: [{ perceptual: { kind: "image", profile: "x".repeat(41), pdq: PDQ } }] });
    bad({ items: [{ perceptual: { kind: "text", profile: "cf-text-3", tier: "char", minhash: [1, 2, 3] } }] });
    bad({ items: [{ perceptual: { kind: "video", profile: "cf-video-1", features: [] } }] });
    bad({ items: [{ perceptual: { kind: "video", profile: "cf-video-1", features: [{ frame: 0, timestamp: 0, pdq: PDQ, quality: 101 }] } }] });
    bad({ items: [{ perceptual: { kind: "audio", profile: "cf-audio-landmark-1", landmarks: [{ hash: 2 ** 24, t: 0 }] } }] });
    bad({ items: [{ perceptual: { kind: "document", profile: "cf-doc-1" } }] });
  });

  test("keeps only the fields the matchers read", () => {
    const { items, limit } = parseLookupRequest({
      items: [{ exact: "a".repeat(64), perceptual: { ...mkImg(PDQ), extra: "x".repeat(1000), __proto__: { polluted: 1 } } }],
    });
    expect(limit).toBe(LOOKUP.DEFAULT_LIMIT);
    expect(items[0].perceptual).toEqual({ kind: "image", profile: "cf-image-1", pdq: PDQ, quality: 95 });
  });

  test("audio is cut to its densest window, short text matches by exact hash only", () => {
    // 40 s of silence (no landmarks), then dense music: the window lands on the music.
    const landmarks = Array.from({ length: 6000 }, (_, k) => ({ hash: k % 1000, t: 900 + k }));
    const { items } = parseLookupRequest({ items: [{ perceptual: { kind: "audio", profile: "cf-audio-landmark-1", landmarks } }] });
    const ts = items[0].perceptual.landmarks.map((l) => l.t);
    expect(ts.length).toBe(LOOKUP.AUDIO_WINDOW_FRAMES);
    expect(Math.min(...ts)).toBeGreaterThanOrEqual(900);

    const micro = parseLookupRequest({ items: [{ exact: "b".repeat(64), perceptual: { kind: "text", profile: "cf-text-3", tier: "micro", exact: "c".repeat(64) } }] });
    expect(micro.items[0].perceptual).toBeNull();
  });

  test("an image with no quality is refused", () => {
    expect(() => parseLookupRequest({ items: [{ perceptual: { kind: "image", profile: "cf-image-1", pdq: PDQ } }] })).toThrow();
  });
});

describe("busy guard", () => {
  test("refuses past the in-flight limit and recovers", async () => {
    const fx = _service();
    const slow = new Proxy(fx.dag, {
      get(t, k) {
        if (k === "findPhashCandidates") return async (...a) => { await new Promise((r) => setTimeout(r, 50)); return t.findPhashCandidates(...a); };
        const v = t[k];
        return typeof v === "function" ? v.bind(t) : v;
      },
    });
    const scoring = initScoring(slow, { nodeId: "n" });
    const svc = createContentService({ dag: slow, scoring, config: { nodeId: "n", mediaLimits: {} }, submitTx: () => {} });
    const body = { items: [{ perceptual: mkImg(PDQ) }] };
    const runs = await Promise.allSettled(Array.from({ length: 12 }, () => svc.lookup(body)));
    const refused = runs.filter((r) => r.status === "rejected");
    expect(refused.length).toBeGreaterThan(0);
    expect(refused[0].reason.code || refused[0].reason.error).toBe("lookup_busy");
    await expect(svc.lookup(body)).resolves.toBeDefined();
  });
});


describe("lookup answers are the same on every index", () => {
  const { storeKeys32 } = require(path.join(SRC, "perceptual", "key32"));
  function flipBits(hex, n) {
    const b = Buffer.from(hex, "hex");
    for (let i = 0; i < n; i++) b[i >> 3] ^= 1 << (i & 7);
    return b.toString("hex");
  }
  test("a copy within 15 bits is found on both indexes, and the threshold is the same on both", async () => {
    const fx = _service();
    const base = "3c".repeat(32);
    _record(fx.dag, { ctid: "OH-0000000000009a-0001" });
    await ingestFingerprint(fx.dag, mkImg(base), { ctid: "OH-0000000000009a-0001", componentIdx: 0, createdAt: T0 });
    const real = fx.dag.phashKey32Ready;
    for (const ready of [true, false]) {
      fx.dag.phashKey32Ready = () => ready;     // false: the 16-bit index, as on a node mid-backfill
      const near = await fx.contentService.lookup({ items: [{ perceptual: mkImg(flipBits(base, 12)) }] });
      const far = await fx.contentService.lookup({ items: [{ perceptual: mkImg(flipBits(base, 40)) }] });
      expect(near.items[0].near.map((c) => c.ctid)).toEqual(["OH-0000000000009a-0001"]);
      expect(far.items[0].near).toEqual([]);     // beyond the 31-bit threshold on both
    }
    fx.dag.phashKey32Ready = real;
    expect(storeKeys32(base)).toHaveLength(8);
  });

  test("pictures below the quality floor never enter the key index", async () => {
    const { MemoryStore } = require(path.join(SRC, "dag"));
    const store = new MemoryStore();
    await ingestFingerprint(store, mkImg("ab".repeat(32), 10), { ctid: "OH-flat" });
    await ingestFingerprint(store, mkImg("cd".repeat(32), 90), { ctid: "OH-good" });
    expect(store._phashKey32.size).toBe(8);
  });
});
