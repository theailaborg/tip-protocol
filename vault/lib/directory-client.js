// Client checks for the key directory (spec section 11). A device pins the newest
// checkpoint it has seen, accepts a new one only if the log signed it, at least one known
// witness cosigned it, and it is consistent with the pin. Then it checks inclusion.
import { checkpoint as CKPT, witnessSig as WIT } from "./signed.js";
import { leafHash, verifyInclusion, verifyConsistency } from "./translog.js";
import { verifyVaultKeyEntry } from "./keys.js";
import { canon, unb64, b64 } from "./util.js";
import { asRing, learnKeys } from "./rotation.js";

// minWitnesses defaults to a majority of the configured witnesses (review B, CR-B-8).
export function createDirectoryClient({ url, logPub, witnessPubs, minWitnesses = Math.floor(witnessPubs.length / 2) + 1, pinned = null, maxAgeMs = 7 * 24 * 3600 * 1000, now = () => Date.now(), fetchImpl = globalThis.fetch.bind(globalThis), onPin, onKeys }) {
  let pin = pinned; // { size, root }
  // logPub: the log's key, or its key ring. A new log key is learnt from a rotation inside the
  // checkpoint's own tree (SPEC section 8a); onKeys(ring) lets the page keep it.
  let ring = asRing("keylog", logPub);
  async function getJson(path) { const r = await fetchImpl(url + path); if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error ?? "directory error"); return r.json(); }

  async function acceptCheckpoint(c) {
    const next = c?.checkpoint ? await learnKeys(ring, c.checkpoint, c.rotations ?? [], now(), { strict: false }) : null;
    if (!next) throw new Error("Checkpoint not signed by the key log.");
    const b = c.checkpoint.body;
    // Count distinct witnesses, not signatures: one witness repeated is still one.
    // Count distinct witnesses, and freshness comes from each witness's own date: the log
    // cannot re-date an old tree on its own (security review round 2, M8).
    const seen = new Set();
    for (const w of c.cosigs ?? []) {
      if (w?.body?.size !== b.size || w.body.root !== b.root || !(now() - w.body.at <= maxAgeMs) || w.body.at > now() + 300000) continue;
      witnessPubs.forEach((p, i) => { if (!seen.has(i) && WIT.verify(w, p)) seen.add(i); });
    }
    if (seen.size < minWitnesses) throw new Error("Checkpoint has no fresh witness cosignature. Try again later.");
    if (pin) {
      if (b.size < pin.size) throw new Error("The key log went backwards. Refusing.");
      if (b.size === pin.size && b.root !== pin.root) throw new Error("The key log forked. Refusing.");
      if (b.size > pin.size) {
        const p = await getJson(`/v1/dir/consistency?from=${pin.size}&to=${b.size}`);
        if (!(await verifyConsistency(pin.size, b.size, unb64(pin.root), unb64(b.root), p.proof.map(unb64)))) throw new Error("The key log is not append-only. Refusing.");
      }
    }
    pin = { size: b.size, root: b.root }; onPin?.(pin);
    if (next !== ring) { ring = next; onKeys?.(ring.toJSON()); }
    return pin;
  }

  // The current vault key of a TIP-ID, bound to its full identity key, freshly checked.
  // mine: the owner's own sharing public key, when the owner checks its own entries at unlock.
  // `foreign` lists entries in the log for another key, which the page shows as a warning: the
  // owner did not make them (or made them on a device that is gone) (review B, CR-B-4).
  async function vaultKeyOf(tipId, identityPub, { mine = null } = {}) {
    const r = await getJson(`/v1/dir/keys/${encodeURIComponent(tipId)}`);
    if (!Array.isArray(r.items) || !r.items.length) throw new Error("This TIP-ID has no vault key yet.");
    const cp = await acceptCheckpoint(r.checkpoint);
    let best = null; const all = [];
    for (const it of r.items) {
      if (it.entry?.kind !== "vault-key") continue;
      const ok = await verifyInclusion(await leafHash(canon(it.entry)), it.index, cp.size, it.proof.map(unb64), unb64(cp.root));
      if (!ok) throw new Error("A key entry is not in the log.");
      if (!(await verifyVaultKeyEntry(it.entry.entry, identityPub))) continue; // entries for an older identity key do not count
      all.push(it.entry.entry);
      if (!best || it.entry.entry.body.version > best.body.version) best = it.entry.entry;
    }
    if (!best) throw new Error("This TIP-ID has no vault key yet.");
    const signedBy = (e) => (e.cert ? "device" : "identity");
    const foreign = mine ? all.filter((e) => e.body.kem_pub !== b64(mine)).map((e) => ({ version: e.body.version, created_at: e.body.created_at, signed_by: signedBy(e) })) : [];
    return { kemPub: unb64(best.body.kem_pub), version: best.body.version, entry: best, signed_by: signedBy(best), foreign, warning: foreign.length > 0, current_is_mine: mine ? best.body.kem_pub === b64(mine) : null };
  }

  return { acceptCheckpoint, vaultKeyOf, get pin() { return pin; }, get logKeys() { return ring.toJSON(); } };
}
