/**
 * RFC 9162 proof verification with SHAKE-256 (TIP for AI Agents 1.11,
 * Section 12.2), written independently of rfc9162.py so the two check each
 * other. Hashing uses @noble/hashes, the library TIP's shared code uses.
 *
 * Reads {"inclusion": [...], "consistency": [...]} as JSON on stdin and
 * prints "<n> of <m> proofs verify". Exit code 0 only when all verify.
 *
 * License: TIPCL-1.0 (see LICENSE.txt at the repository root).
 */

"use strict";

const path = require("path");
const { shake256 } = require(path.join(__dirname, "..", "..", "node_modules", "@noble", "hashes", "sha3.js"));

const hex = (b) => Buffer.from(b).toString("hex");
const bytes = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const H = (...parts) => shake256(Buffer.concat(parts.map((p) => Buffer.from(p))), { dkLen: 32 });
const leafHash = (d) => H([0x00], d);
const nodeHash = (l, r) => H([0x01], l, r);

function verifyInclusion(leaf, index, size, proof, root) {
  if (!(index >= 0 && index < size)) return false;
  let fn = index, sn = size - 1, r = leafHash(leaf);
  for (const p of proof) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      r = nodeHash(p, r);
      if (!(fn & 1)) while (fn && !(fn & 1)) { fn >>= 1; sn >>= 1; }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && hex(r) === hex(root);
}

function verifyConsistency(oldSize, newSize, oldRoot, newRoot, proof) {
  if (!(oldSize > 0 && oldSize <= newSize)) return false;
  if (oldSize === newSize) return proof.length === 0 && hex(oldRoot) === hex(newRoot);
  if (proof.length === 0) return false;
  if ((oldSize & (oldSize - 1)) === 0) proof = [oldRoot, ...proof];
  let fn = oldSize - 1, sn = newSize - 1;
  while (fn & 1) { fn >>= 1; sn >>= 1; }
  let fr = proof[0], sr = proof[0];
  for (const c of proof.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      if (!(fn & 1)) while (fn && !(fn & 1)) { fn >>= 1; sn >>= 1; }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && hex(fr) === hex(oldRoot) && hex(sr) === hex(newRoot);
}

let input = "";
process.stdin.on("data", (c) => { input += c; });
process.stdin.on("end", () => {
  const cases = JSON.parse(input);
  let ok = 0, total = 0;
  for (const c of cases.inclusion || []) {
    total += 1;
    if (verifyInclusion(bytes(c.leaf), c.index, c.size, c.proof.map(bytes), bytes(c.root))) ok += 1;
  }
  for (const c of cases.consistency || []) {
    total += 1;
    if (verifyConsistency(c.old, c.new, bytes(c.old_root), bytes(c.new_root), c.proof.map(bytes))) ok += 1;
  }
  console.log(`${ok} of ${total} proofs verify`);
  process.exit(ok === total ? 0 : 1);
});
