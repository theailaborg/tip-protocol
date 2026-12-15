// Merkle tree over 64 KiB blocks of a stored copy (spec section 7). Leaf and node hashes are
// domain separated and the final root binds the block count, so a short or padded copy
// cannot reuse a valid root.
import { concat, sha256, u64be, equal, te, b64 } from "./util.js";

// Segment table (spec section 7a): one hash per unsealed segment, so a reader can check each
// segment against the creator's signed receipt before it opens or releases a single byte.
const SEG_PREFIX = te.encode("tip-vault segment v2|"), TABLE_PREFIX = te.encode("tip-vault segment table v2|");
export async function segmentHash(i, ct) { return sha256(concat(SEG_PREFIX, u64be(i), ct)); }
export async function segmentTableHash(n, table) {
  if (!Number.isSafeInteger(n) || n < 1 || !(table instanceof Uint8Array) || table.length !== 32 * n) throw new Error("bad segment table");
  return b64(await sha256(concat(TABLE_PREFIX, u64be(n), table)));
}

export const AUDIT_BLOCK = 64 * 1024;

export async function leafHash(i, block) { return sha256(concat(Uint8Array.of(0), u64be(i), block)); }
async function nodeHash(l, r) { return sha256(concat(Uint8Array.of(1), l, r)); }
export async function finalRoot(top, n) { return sha256(concat(Uint8Array.of(2), u64be(n), top)); }

// Build all levels from leaf hashes. An odd node is promoted unchanged (no duplication).
export async function levelsFromLeaves(leaves) {
  if (!leaves.length) throw new Error("no blocks");
  const levels = [leaves];
  let cur = leaves;
  while (cur.length > 1) {
    const next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(i + 1 < cur.length ? await nodeHash(cur[i], cur[i + 1]) : cur[i]);
    levels.push(next); cur = next;
  }
  return levels;
}
export async function rootOf(levels) { return finalRoot(levels[levels.length - 1][0], levels[0].length); }

export function prove(levels, i) {
  const path = [];
  for (let l = 0; l < levels.length - 1; l++) {
    const sib = i ^ 1;
    if (sib < levels[l].length) path.push({ left: sib < i, h: levels[l][sib] });
    i >>= 1;
  }
  return path;
}

export async function verify(root, n, i, block, path) {
  if (!Number.isSafeInteger(i) || i < 0 || i >= n) return false;
  let h = await leafHash(i, block), idx = i, width = n;
  let p = 0;
  for (let l = 0; width > 1; l++) {
    const sib = idx ^ 1;
    if (sib < width) {
      const step = path[p++]; if (!step || step.left !== (sib < idx)) return false;
      h = step.left ? await nodeHash(step.h, h) : await nodeHash(h, step.h);
    }
    idx >>= 1; width = Math.ceil(width / 2);
  }
  if (p !== path.length) return false;
  return equal(await finalRoot(h, n), root);
}

// Leaf hashes for a sequence of stored segments, cut into 64 KiB blocks across segment edges.
export async function leavesOfSegments(segments) {
  const leaves = []; let carry = new Uint8Array(0); let idx = 0;
  for (const s of segments) {
    let buf = carry.length ? concat(carry, s) : s; let o = 0;
    while (buf.length - o >= AUDIT_BLOCK) { leaves.push(await leafHash(idx++, buf.subarray(o, o + AUDIT_BLOCK))); o += AUDIT_BLOCK; }
    carry = buf.slice(o);
  }
  if (carry.length) leaves.push(await leafHash(idx++, carry));
  return leaves;
}

// Streaming version: push segments one at a time, keep only the 32-byte leaf hashes.
export function createLeafBuilder() {
  const leaves = []; let carry = new Uint8Array(0); let idx = 0;
  return {
    async push(seg) {
      const buf = carry.length ? concat(carry, seg) : seg; let o = 0;
      while (buf.length - o >= AUDIT_BLOCK) { leaves.push(await leafHash(idx++, buf.subarray(o, o + AUDIT_BLOCK))); o += AUDIT_BLOCK; }
      carry = buf.slice(o);
    },
    async finish() { if (carry.length) { leaves.push(await leafHash(idx++, carry)); carry = new Uint8Array(0); } return leaves; },
  };
}

// Pick k distinct block indexes from an unpredictable seed.
export async function challenge(n, k, seed) {
  const out = new Set(); let ctr = 0;
  const base = await sha256(seed);
  while (out.size < Math.min(k, n)) {
    const h = await sha256(concat(base, u64be(ctr++)));
    const v = new DataView(h.buffer).getUint32(0);
    out.add(v % n);
  }
  return [...out].sort((a, b) => a - b);
}
