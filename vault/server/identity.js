// Looks up a TIP-ID's ML-DSA public keys from a read replica (never a validator in
// production). resolve(tipId) gives the current key; resolve.at(tipId, ts) gives the key
// that was valid at time ts, so statements signed before a key change still verify
// (security review H7). Successes are cached for 5 minutes and failures for 1 minute, so
// strangers cannot drive up lookup cost (cost line V_tipid).
import { unhex } from "../lib/util.js";

const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;

export function createIdentityResolver({ baseUrl, staticMap, ttlMs = 5 * 60 * 1000, failTtlMs = 60 * 1000, maxEntries = 50000, fetchImpl = fetch }) {
  const cache = new Map();
  const remember = (k, v) => { cache.delete(k); cache.set(k, v); while (cache.size > maxEntries) cache.delete(cache.keys().next().value); };
  async function history(tipId) {
    // Only well-formed TIP-IDs ever reach the read replica (every lookup costs the Lab).
    if (typeof tipId !== "string" || !TIP_ID_RE.test(tipId)) throw new Error("not a TIP-ID");
    if (staticMap) {
      const v = staticMap[tipId]; if (!v) throw new Error("unknown TIP-ID");
      return Array.isArray(v) ? v.map((k) => ({ pub: unhex(k.public_key), from: k.valid_from_ts ?? 0, to: k.valid_to_ts ?? null })) : [{ pub: unhex(v), from: 0, to: null }];
    }
    const c = cache.get(tipId);
    if (c && Date.now() - c.at < (c.err ? failTtlMs : ttlMs)) { if (c.err) throw new Error(c.err); return c.keys; }
    try {
      const r = await fetchImpl(`${baseUrl}/v1/identity/${encodeURIComponent(tipId)}/keys`, { signal: AbortSignal.timeout(5000) });
      if (!r.ok) throw new Error("identity lookup failed");
      const j = await r.json(); const d = j.data ?? j;
      // Node shape: { tip_id, rotations, keys: [{ public_key, algorithm, valid_from_ts, valid_to_ts }] }
      const keys = (Array.isArray(d?.keys) ? d.keys : []).filter((k) => (k.algorithm ?? "ml-dsa-65") === "ml-dsa-65" && /^[0-9a-f]+$/.test(k.public_key ?? ""))
        .map((k) => ({ pub: unhex(k.public_key), from: Number(k.valid_from_ts ?? 0), to: k.valid_to_ts == null ? null : Number(k.valid_to_ts) }));
      if (!keys.length) throw new Error("no ML-DSA-65 key");
      remember(tipId, { keys, at: Date.now() });
      return keys;
    } catch (e) { remember(tipId, { err: e.message, at: Date.now() }); throw e; }
  }
  async function resolve(tipId) { const ks = await history(tipId); const cur = ks.filter((k) => k.to == null).pop(); if (!cur) throw new Error("no current key"); return cur.pub; }
  resolve.at = async (tipId, ts) => { const ks = await history(tipId); const k = ks.filter((x) => x.from <= ts && (x.to == null || ts < x.to)).pop() ?? ks.filter((x) => x.to == null).pop(); if (!k) throw new Error("no key for that time"); return k.pub; };
  return resolve;
}
