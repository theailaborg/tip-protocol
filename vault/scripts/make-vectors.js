// Writes vectors/tipv1.json: fixed inputs and expected outputs for an independent
// implementation. Randomness is replaced by a SHA-256 counter stream seeded per vector.
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
let stream = { seed: "", ctr: 0 };
const det = (buf) => { for (let o = 0; o < buf.length; o += 32) { const h = createHash("sha256").update(stream.seed + "|" + stream.ctr++).digest(); buf.set(h.subarray(0, Math.min(32, buf.length - o)), o); } return buf; };
globalThis.crypto.getRandomValues = det;
const F = await import("../lib/format.js");
const M = await import("../lib/merkle.js");
const K = await import("../lib/keys.js");
const { b64, hex, concat } = await import("../lib/util.js");
const out = { format: "tipv1", receipt: 2, record: 2, note: "Randomness for each vector = SHA-256(seed '|' counter) for counter 0,1,2,... X-Wing and ML-DSA-65 are tested with the draft's and NIST ACVP vectors (test/kat). unsealed_root and seg_table are the receipt v2 fields (spec sections 7 and 7a); record_v2 is the padded file record (section 3).", vectors: [] };
for (const [seed, len] of [["empty", 0], ["one-byte", 1], ["short", 100], ["segment-edge", 1048568], ["two-segments", 1048577]]) {
  stream = { seed, ctr: 0 };
  const ownerKey = det(new Uint8Array(32));
  const owner = await F.ownerRecipient(ownerKey);
  const pt = det(new Uint8Array(len));
  const o = await F.sealBytes(pt, [owner]);
  const ctx = await F.openHeader(o.header, owner);
  const seal0 = await F.placeSealer(await F.placeKeyRaw(ctx, 0));
  const stored = await Promise.all(o.segments.map((s, i) => seal0(i, s)));
  const root = await M.rootOf(await M.levelsFromLeaves(await M.leavesOfSegments(stored)));
  const unsealedRoot = await M.rootOf(await M.levelsFromLeaves(await M.leavesOfSegments(o.segments)));
  const table = concat(...(await Promise.all(o.segments.map((s, i) => M.segmentHash(i, s)))));
  const record = await F.sealRecord(ctx, { name: "vector-" + seed + ".bin", size: len });
  const sha = (b) => createHash("sha256").update(b).digest("hex");
  out.vectors.push({ seed, plaintext_len: len, plaintext_sha256: sha(pt), owner_key: b64(ownerKey), file_key: b64(ctx.fk), header: o.header,
    object_id: await F.objectId(o.header), segments_sha256: o.segments.map(sha), place0_root: b64(root), place0_sha256: stored.map(sha),
    unsealed_root: b64(unsealedRoot), seg_table: await M.segmentTableHash(o.segments.length, table), record_v2: record, record_v2_meta: { name: "vector-" + seed + ".bin", size: len } });
}
stream = { seed: "recovery", ctr: 0 };
const rc = await K.newRecoveryCode();
out.recovery_code = { raw: b64(rc.raw), text: rc.text };
writeFileSync(new URL("../vectors/tipv1.json", import.meta.url), JSON.stringify(out, null, 1));
console.log("wrote", out.vectors.length, "vectors");
