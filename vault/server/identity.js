// Looks up a TIP-ID's current ML-DSA public key from a read replica (never a validator in
// production). Cached for a few minutes; a failed lookup refuses the request.
import { unhex } from "../lib/util.js";

export function createIdentityResolver({ baseUrl, staticMap, ttlMs = 5 * 60 * 1000, fetchImpl = fetch }) {
  const cache = new Map();
  return async function resolve(tipId) {
    if (staticMap) { const h = staticMap[tipId]; if (!h) throw new Error("unknown TIP-ID"); return unhex(h); }
    const c = cache.get(tipId);
    if (c && Date.now() - c.at < ttlMs) return c.pub;
    const r = await fetchImpl(`${baseUrl}/v1/identity/${encodeURIComponent(tipId)}/keys`, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error("identity lookup failed");
    const j = await r.json(); const d = j.data ?? j;
    // Node shape (key-service getKeyHistory): { tip_id, rotations, keys: [{ public_key,
    // algorithm, valid_from_ts, valid_to_ts }] }. The current key has no valid_to_ts.
    const keys = Array.isArray(d?.keys) ? d.keys : [];
    const cur = keys.filter((k) => k.valid_to_ts == null && (k.algorithm ?? "ml-dsa-65") === "ml-dsa-65").pop();
    const hex = cur?.public_key;
    if (!hex) throw new Error("no current ML-DSA-65 key");
    const pub = unhex(hex);
    cache.set(tipId, { pub, at: Date.now() });
    return pub;
  };
}
