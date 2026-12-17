// Append-only transparency log (RFC 6962 style hashing, RFC 9162 proof shapes) for the
// vault key directory, storage operator registry and library checkpoints (spec section 11).
import { concat, sha256, equal, te } from "./util.js";

const leafH = (d) => sha256(concat(Uint8Array.of(0), typeof d === "string" ? te.encode(d) : d));
const nodeH = (l, r) => sha256(concat(Uint8Array.of(1), l, r));
const largestPow2Below = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };

export async function leafHash(d) { return leafH(d); }

// Merkle tree hash over leaf hashes [a, b).
export async function mth(leaves, a = 0, b = leaves.length) {
  const n = b - a;
  if (n === 0) return sha256(new Uint8Array(0));
  if (n === 1) return leaves[a];
  const k = largestPow2Below(n);
  return nodeH(await mth(leaves, a, a + k), await mth(leaves, a + k, b));
}

export async function inclusionProof(leaves, m, a = 0, b = leaves.length) {
  const n = b - a; if (n <= 1) return [];
  const k = largestPow2Below(n);
  if (m - a < k) return [...(await inclusionProof(leaves, m, a, a + k)), await mth(leaves, a + k, b)];
  return [...(await inclusionProof(leaves, m, a + k, b)), await mth(leaves, a, a + k)];
}

export async function verifyInclusion(leaf, index, size, proof, root) {
  if (index >= size) return false;
  let fn = index, sn = size - 1, r = leaf, i = 0;
  for (const p of proof) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) { r = await nodeH(p, r); while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; } }
    else r = await nodeH(r, p);
    fn >>= 1; sn >>= 1; i++;
  }
  return sn === 0 && equal(r, root);
}

// Consistency proof between sizes m <= n (RFC 6962 SUBPROOF).
export async function consistencyProof(leaves, m, n = leaves.length) {
  async function sub(m, a, b, start) {
    const n = b - a;
    if (m === n) return start ? [] : [await mth(leaves, a, b)];
    const k = largestPow2Below(n);
    if (m <= k) return [...(await sub(m, a, a + k, start)), await mth(leaves, a + k, b)];
    return [...(await sub(m - k, a + k, b, false)), await mth(leaves, a, a + k)];
  }
  if (m === 0 || m === n) return [];
  return sub(m, 0, n, true);
}

export async function verifyConsistency(m, n, oldRoot, newRoot, proof) {
  if (m === n) return proof.length === 0 && equal(oldRoot, newRoot);
  if (m === 0 || m > n) return false;
  let p = [...proof];
  if ((m & (m - 1)) === 0) p = [oldRoot, ...p];
  let fn = m - 1, sn = n - 1;
  while ((fn & 1) === 1) { fn >>= 1; sn >>= 1; }
  let fr = p[0], sr = p[0];
  for (const c of p.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = await nodeH(c, fr); sr = await nodeH(c, sr);
      while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else sr = await nodeH(sr, c);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && equal(fr, oldRoot) && equal(sr, newRoot);
}
