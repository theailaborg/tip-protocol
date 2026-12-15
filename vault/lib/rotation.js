// Signing key rotation for the audit service and the key log (SPEC section 8a). A rotation is
// one statement signed by the old key and by the new key (proof of possession). Old and new
// keys overlap for a window; after it the old key signs nothing new. Statements are checked
// against the keys that were valid at their own time, so history signed by an old key keeps
// verifying after the old key expires. Every rotation is recorded in the witnessed key log.
import { te, canon, b64, unb64, sha256 } from "./util.js";
import { sig, CTX } from "./pq.js";
import { MAX_SKEW_MS } from "./request.js";
import { checkpoint as CKPT } from "./signed.js";
import { leafHash, verifyInclusion } from "./translog.js";

export const MAX_OVERLAP_MS = 30 * 86400e3;
export const SERVICES = ["audit", "keylog"];
export const keyId = async (pub) => b64((await sha256(pub)).subarray(0, 16));

export async function makeRotation({ service, oldSk, oldPub, newSk, newPub, at = Date.now(), overlapMs = 7 * 86400e3 }) {
  if (!SERVICES.includes(service)) throw new Error("unknown service");
  if (!(overlapMs > 0 && overlapMs <= MAX_OVERLAP_MS)) throw new Error("bad overlap");
  const body = { t: "tip-vault-key-rotation", v: 1, service, old_key: await keyId(oldPub), new_pub: b64(newPub), at, old_until: at + overlapMs };
  const m = te.encode(canon(body));
  return { body, sig: b64(sig.sign(m, oldSk, CTX.rotation)), new_sig: b64(sig.sign(m, newSk, CTX.rotation)) };
}

// A key ring: [{ pub, id, from, until }]. `from` and `until` bound the time a key may sign.
// The first key has no start; the newest has no end until it is rotated out.
export function keyRing(service, initial) {
  let keys = [];
  const list = initial instanceof Uint8Array ? [{ pub: initial }] : Array.isArray(initial) ? initial : initial?.keys ?? [];
  for (const k of list) keys.push({ pub: k.pub instanceof Uint8Array ? k.pub : unb64(k.pub), id: k.id ?? null, from: k.from ?? null, until: k.until ?? null });
  const rotations = [...(initial?.rotations ?? [])];
  const ready = (async () => { for (const k of keys) k.id = k.id ?? await keyId(k.pub); })();
  const validAt = (k, t) => (k.from == null || t >= k.from) && (k.until == null || t <= k.until);
  const ring = {
    service, ready,
    get keys() { return keys.map((k) => ({ ...k })); },
    get rotations() { return [...rotations]; },
    // Keys that may have signed something dated t.
    at(t) { return keys.filter((k) => validAt(k, t)).map((k) => k.pub); },
    // The key that signs from now on.
    get current() { return keys[keys.length - 1]?.pub ?? null; },
    // true when some key valid at every time in `times` verifies with fn(pub).
    verifyAt(times, fn) { const ts = Array.isArray(times) ? times : [times]; return keys.some((k) => ts.every((t) => validAt(k, t)) && fn(k.pub)); },
    // Check a rotation without changing the ring. Returns the ring it would make, or throws.
    // strict: the old key must still be valid now (services that hear of the rotation live). A
    // client catching up on rotations proven inside a witnessed checkpoint passes strict false.
    async check(rot, now = Date.now(), { strict = true } = {}) {
      await ready;
      const b = rot?.body;
      if (!b || b.t !== "tip-vault-key-rotation" || b.v !== 1 || b.service !== service) throw new Error("not a rotation for this service");
      if (!Number.isSafeInteger(b.at) || !Number.isSafeInteger(b.old_until) || b.old_until <= b.at || b.old_until - b.at > MAX_OVERLAP_MS) throw new Error("bad rotation window");
      if (b.at > now + MAX_SKEW_MS) throw new Error("rotation dated in the future");
      let newPub; try { newPub = unb64(b.new_pub); } catch { throw new Error("bad new key"); }
      const m = te.encode(canon(b));
      // The same rotation again (a replay or a retry) changes nothing.
      if (rotations.some((r) => canon(r.body) === canon(b) && r.sig === rot.sig)) return null;
      const old = keys.find((k) => k.id === b.old_key);
      if (!old || !validAt(old, b.at) || (strict && !validAt(old, now))) throw new Error("the rotation is not signed by a key valid now");
      if (!sig.verify(unb64(rot.sig ?? ""), m, old.pub, CTX.rotation)) throw new Error("bad rotation signature");
      if (!sig.verify(unb64(rot.new_sig ?? ""), m, newPub, CTX.rotation)) throw new Error("the new key did not sign the rotation");
      const nid = await keyId(newPub);
      if (keys.some((k) => k.id === nid)) return null; // already known
      const next = keys.map((k) => ({ ...k }));
      const o = next.find((k) => k.id === old.id); o.until = Math.min(o.until ?? Infinity, b.old_until);
      next.push({ pub: newPub, id: nid, from: b.at, until: null });
      return next;
    },
    async apply(rot, now = Date.now(), opts) { const next = await ring.check(rot, now, opts); if (!next) return false; keys = next; rotations.push(rot); return true; },
    clone() { return keyRing(service, ring.toJSON()); },
    toJSON() { return { service, keys: keys.map((k) => ({ pub: b64(k.pub), id: k.id, from: k.from, until: k.until })), rotations }; },
  };
  return ring;
}
// Accept a single public key, a key ring, or a saved ring.
export const asRing = (service, x) => (x && typeof x.verifyAt === "function" ? x : keyRing(service, x));

// The key ring that verifies `checkpoint`: the current one, or one extended by rotations that
// the checkpoint's own tree holds (checked by inclusion proof). Null when nothing verifies.
// A key must be valid both at the checkpoint's date and now, so an expired key signs nothing new.
export async function learnKeys(ring, checkpoint, rotations, now, { strict = true } = {}) {
  const b = checkpoint?.body;
  const ok = (r) => r.verifyAt([b?.at, now], (pub) => CKPT.verify(checkpoint, pub));
  if (!b) return null;
  if (ok(ring)) return ring;
  const next = ring.clone(); await next.ready; let learnt = false;
  for (const it of Array.isArray(rotations) ? rotations : []) {
    if (it?.entry?.kind !== "rotation" || !Number.isSafeInteger(it.index) || !Array.isArray(it.proof)) continue;
    if (!(await verifyInclusion(await leafHash(canon(it.entry)), it.index, b.size, it.proof.map(unb64), unb64(b.root)))) continue;
    try { if (await next.apply(it.entry.rotation, now, { strict })) learnt = true; } catch {}
  }
  return learnt && ok(next) ? next : null;
}

