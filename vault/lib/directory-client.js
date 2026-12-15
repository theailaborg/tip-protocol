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

// ---------- setup that can be resumed
// Setup saves the account record at places and then publishes the vault's sharing key to the
// key log. If the second step fails (the key log is busy or down), the vault exists but nobody
// can share with it yet. setupStatus tells the page which state it is in, and publishVaultKey
// finishes (or repeats) the key-log step on its own, so the page never offers a second setup.
//   records: the account records the places hold for this TIP-ID (empty: no vault)
//   pinnedAcctPub: the acct_pub this browser saved when it made the vault, if any
export async function setupStatus({ records, dir, tipId, identityPub, pinnedAcctPub = null }) {
  if (!records?.length) return { state: "none" };
  const record = (pinnedAcctPub && records.find((r) => r.acct_pub === pinnedAcctPub)) || records[0];
  let key = null;
  try { key = await dir.vaultKeyOf(tipId, identityPub); } catch (e) { if (!/no vault key/i.test(e.message)) throw e; }
  if (!key) return { state: "half-done", why: "the key log has no sharing key for this vault yet", record };
  if (b64(key.kemPub) !== record.kem_pub) return { state: "half-done", why: "the key log holds another sharing key", record };
  return { state: "done", record, version: key.version };
}
// Publish kemPub as this TIP-ID's next vault key unless the key log already holds it. Retries a
// busy key log (429, 5xx) and a version race (409 names the next version).
export async function publishVaultKey({ url, dir, tipId, identityPub, identitySk, deviceSk, cert, kemPub, vaultKeyEntry, fetchImpl = globalThis.fetch.bind(globalThis), retries = 4, retryMs = 1000, now = () => Date.now() }) {
  let version = null;
  for (let attempt = 0; ; attempt++) {
    let have = null;
    try { have = await dir.vaultKeyOf(tipId, identityPub); } catch (e) { if (!/no vault key/i.test(e.message)) { if (attempt >= retries) throw e; await new Promise((r) => setTimeout(r, retryMs * (attempt + 1))); continue; } }
    if (have && b64(have.kemPub) === b64(kemPub)) return { published: false, version: have.version };
    const v = Math.max(version ?? 0, (have?.version ?? 0) + 1);
    const entry = await vaultKeyEntry({ tipId, identityPub, identitySk, deviceSk, cert, kemPub, version: v, now: now() });
    let r, body = {};
    try { r = await fetchImpl(url + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry }) }); body = await r.json().catch(() => ({})); } catch (e) { r = { status: 503 }; body = { error: e.message }; }
    if (r.status === 200) return { published: true, version: v, index: body.index };
    if (attempt >= retries) throw new Error(body.error || "The key log did not accept your vault key.");
    if (r.status === 409) { const m = /version for this TIP-ID is (\d+)/.exec(body.error ?? ""); version = m ? Number(m[1]) : null; continue; }
    if (r.status === 429 || r.status >= 500) { await new Promise((res) => setTimeout(res, retryMs * (attempt + 1))); continue; }
    throw new Error(body.error || "The key log did not accept your vault key.");
  }
}
