"use strict";

// 32-bit PDQ keys: 8 stored keys per code, 264 query keys, and the recall
// guarantee the public lookup relies on (any code within Hamming 15 shares a key).

const crypto = require("crypto");
const { storeKeys32, queryKeys32, mergedQueryKeys32, KEY32_RECALL_DISTANCE } = require("../../src/perceptual/key32");
const { MemoryStore } = require("../../src/dag");
const { ingestFingerprint } = require("../../src/perceptual/ingest");
const { matchImage } = require("../../src/perceptual/matcher");
const { hammingHex } = require("tip-content-fingerprint/src/image/hamming");

const rnd = () => crypto.randomBytes(32).toString("hex");
function flipBits(hex, n) {
  const b = Buffer.from(hex, "hex");
  const picked = new Set();
  while (picked.size < n) picked.add(crypto.randomInt(256));
  for (const i of picked) b[i >> 3] ^= 1 << (i & 7);
  return b.toString("hex");
}

test("key layout", () => {
  const pdq = "0123456789abcdef".repeat(4);
  const keys = storeKeys32(pdq);
  expect(keys).toHaveLength(8);
  expect(keys[0]).toBe(0x01234567);
  expect(keys[1]).toBe(2 ** 32 + 0x89abcdef);
  expect(keys.every((k) => Number.isSafeInteger(k) && k < 2 ** 35)).toBe(true);
  expect(queryKeys32(pdq)).toHaveLength(264);
  expect(new Set(queryKeys32(pdq)).size).toBe(264);
  expect(storeKeys32("zz")).toEqual([]);
  expect(queryKeys32("A".repeat(64))).toEqual([]);
  expect(mergedQueryKeys32([pdq, pdq])).toHaveLength(264);
});

test(`every code within Hamming ${KEY32_RECALL_DISTANCE} shares a probed key (2,000 random trials)`, () => {
  for (let t = 0; t < 2000; t++) {
    const a = rnd();
    const d = crypto.randomInt(KEY32_RECALL_DISTANCE + 1);
    const b = flipBits(a, d);
    expect(hammingHex(a, b)).toBe(d);
    const stored = new Set(storeKeys32(a));
    expect(queryKeys32(b).some((k) => stored.has(k))).toBe(true);
  }
});

test("matchImage through the key index finds copies up to 15 bits and refuses far codes", async () => {
  const dag = new MemoryStore();
  const base = Array.from({ length: 200 }, rnd);
  for (let i = 0; i < base.length; i++) {
    await ingestFingerprint(dag, { profile: "cf-image-1", kind: "image", pdq: base[i], quality: 90 }, { ctid: `OH-${String(i).padStart(14, "0")}-0001` });
  }
  for (let i = 0; i < base.length; i++) {
    const q = flipBits(base[i], 1 + (i % KEY32_RECALL_DISTANCE));
    const hits = await matchImage(dag, { profile: "cf-image-1", kind: "image", pdq: q, quality: 90 }, { key32: true });
    expect(hits.map((h) => h.ctid)).toContain(`OH-${String(i).padStart(14, "0")}-0001`);
  }
  const far = await matchImage(dag, { profile: "cf-image-1", kind: "image", pdq: rnd(), quality: 90 }, { key32: true });
  expect(far).toEqual([]);
});
