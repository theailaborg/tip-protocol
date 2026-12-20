// Share links for people without a TIP-ID (SPEC section 20). A link is
//   https://vault.theailab.org/l/<link id>#<secret>
// The secret after "#" never reaches a server. It, and an optional password, make the link key,
// which opens a small sealed package: the file's key and its name, type and size. The audit
// service keeps the package, the limits and a check value for the password; it signs a short
// download pass for each place, and places serve the file's encrypted bytes against that pass.
import { b64, unb64, te, hkdf, hmac, gcmSeal, gcmOpen, randomBytes, wipe, concat, readU64be, equal } from "./util.js";
import * as F from "./format.js";
import { createLeafBuilder, levelsFromLeaves, rootOf, segmentHash, segmentTableHash } from "./merkle.js";

export const LINK_ID_RE = /^[A-Za-z0-9_-]{22}$/;
export const LINK_MAX_MS = 30 * 86400e3;          // a link lasts at most 30 days, the default
export const LINK_MAX_DOWNLOADS = 1000;
export const LINKS_PER_FILE = 20, LINKS_PER_PERSON = 500;
export const LINK_PASS_MS = 2 * 60e3;              // a pass lasts 2 minutes; an open download renews it
export const LINK_SESSION_MS = 6 * 3600e3;        // how long one opening may renew its passes
export const PW_ITERATIONS = 600000;              // PBKDF2-SHA-256 on the device
export const MAX_BLOB = 4096;                     // the sealed package, base64url chars

const subtle = globalThis.crypto.subtle;
// The password, stretched on the device; the salt is the link id.
async function passwordKey(password, linkId) {
  const k = await subtle.importKey("raw", te.encode(String(password).normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: te.encode("tip-vault link password v1|" + linkId), iterations: PW_ITERATIONS }, k, 256));
}
// The link key, and (with a password) the check value the audit service keeps to refuse wrong
// guesses. The check value needs the secret after "#" as well as the password, so a copy of the
// audit service's records alone cannot be used to test passwords.
export async function linkKeys(secret, linkId, password = null) {
  if (!password) return { key: await hkdf(secret, new Uint8Array(32), "tip-vault link key v1|" + linkId), check: null };
  const pk = await passwordKey(password, linkId);
  try {
    const key = await hkdf(concat(secret, pk), new Uint8Array(32), "tip-vault link key v1|pw|" + linkId);
    const ck = await hkdf(secret, new Uint8Array(32), "tip-vault link check key v1|" + linkId);
    const check = b64(await hmac(ck, pk)); wipe(ck);
    return { key, check };
  } finally { wipe(pk); }
}
export const newLinkId = () => b64(randomBytes(16));
export const newLinkSecret = () => randomBytes(32);
const blobAad = (linkId, objectId) => te.encode(`tip-vault link package v1|${linkId}|${objectId}`);
export async function sealLinkPackage(key, linkId, objectId, pkg) {
  const iv = randomBytes(12);
  return { v: 1, iv: b64(iv), ct: b64(await gcmSeal(key, iv, te.encode(JSON.stringify(pkg)), blobAad(linkId, objectId))) };
}
export async function openLinkPackage(key, linkId, objectId, blob) {
  return JSON.parse(new TextDecoder().decode(await gcmOpen(key, unb64(blob.iv), unb64(blob.ct), blobAad(linkId, objectId))));
}

// Read and decrypt one stored file, checking every segment against its creator's receipt.
// get(path, raw) fetches from the place. Shared by the vault client and the link page.
// base: where the place serves it. A file from a request link has no signed receipt yet: its
// segments are checked against the table that came with it, and the sizes against its record.
export async function readObject({ get, id, mt, ctx, onProgress = null, sink = null, base = "/v1/vault/objects", noReceipt = false }) {
  // Only an upload waiting in quarantine (openDrop) is read without a signed receipt.
  const rc = noReceipt ? { n: mt.n, stored_len: mt.stored_len, seg_table: null, unsealed_root: null } : mt.receipt?.body;
  if (!noReceipt && (!rc || typeof rc.seg_table !== "string" || typeof rc.unsealed_root !== "string")) throw new Error("The file has no creator's receipt.");
  const table = await get(`${base}/${id}/table`, true);
  if (table.length !== 32 * rc.n || (!noReceipt && (await segmentTableHash(rc.n, table)) !== rc.seg_table)) throw new Error("The segment table does not match its creator's receipt.");
  const unseal = await F.placeSealer(await F.placeKeyRaw(ctx, mt.slot));
  const unsealedLeaves = createLeafBuilder();
  let L = -1, out = null, written = 0, first = null, last = null, total = 0;
  for (let i = 0; i < mt.n; i++) {
    const stored = await get(`${base}/${id}/segments/${i}`, true);
    const ct = await unseal(i, stored);
    if (!equal(await segmentHash(i, ct), table.subarray(32 * i, 32 * i + 32))) throw new Error(`Segment ${i} does not match its creator's receipt.`);
    total += ct.length; await unsealedLeaves.push(ct);
    const pt = await F.openSegment(ctx, i, mt.n, ct);
    if (i === 0) { first = pt; L = readU64be(pt, 0); if (L > mt.n * ctx.seg) throw new Error("bad length"); if (!sink) out = new Uint8Array(L); }
    if (i === mt.n - 1) last = pt;
    F.checkPadding(i, pt, L, ctx.seg);
    const start = i * ctx.seg, from = Math.max(0, 8 - start), to = Math.min(pt.length, L + 8 - start);
    if (to > from) { const chunk = pt.subarray(from, to); if (sink) await sink(chunk); else out.set(chunk, written); written += chunk.length; }
    onProgress?.({ done: i + 1, total: mt.n });
  }
  if (F.finish(first, last, mt.n, ctx.seg) !== L || written !== L) throw new Error("length mismatch");
  const uroot = b64(await rootOf(await levelsFromLeaves(await unsealedLeaves.finish())));
  if (total !== rc.stored_len || (!noReceipt && uroot !== rc.unsealed_root)) throw new Error("The file does not match its creator's receipt.");
  return { data: out, length: L };
}

// ---------- the link page: no TIP-ID, no device key. coordUrl: the audit service; placeUrls:
// place id to URL (from the vault's public config).
async function j(r) { let o = null; try { o = await r.json(); } catch {} if (!r.ok) throw Object.assign(new Error(o?.error ?? r.statusText), { status: r.status }); return o; }
export async function linkInfo({ coordUrl, id, fetchImpl = fetch }) { return j(await fetchImpl(`${coordUrl}/v1/link/${id}`)); }
// Open a link: the password check (if any), one download counted, a pass for each place. Then
// the file from the first place that serves it, decrypted here. Returns the bytes, the name,
// type and size from the package, and the creator's TIP-ID with their signed receipt.
export async function openLink({ coordUrl, id, secret, password = null, placeUrls, fetchImpl = fetch, onProgress = null, sink = null }) {
  const { key, check } = await linkKeys(secret, id, password);
  try {
    const o = await j(await fetchImpl(`${coordUrl}/v1/link/${id}/open`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(check ? { check } : {}) }));
    const pkg = await openLinkPackage(key, id, o.object_id, o.package);
    const fk = unb64(pkg.fk);
    let passes = o.passes, lastErr = null;
    // Passes last 2 minutes; a download that takes longer gets new ones for the same opening,
    // which stop as soon as the link is taken back.
    const renew = async () => { passes = (await j(await fetchImpl(`${coordUrl}/v1/link/${id}/renew`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ session: o.session }) }))).passes; };
    for (const placeId of o.passes.map((p) => p.body.place_id)) {
      const base = placeUrls[placeId]; if (!base) continue;
      const passFor = () => b64(te.encode(JSON.stringify(passes.find((p) => p.body.place_id === placeId))));
      const fetchOnce = (path) => fetchImpl(base + path, { headers: { "x-tip-vault-link-pass": passFor() } });
      const get = async (path, raw) => {
        let r = await fetchOnce(path);
        if (r.status === 403 && o.session) { await renew(); r = await fetchOnce(path); }
        if (!r.ok) { let m = r.statusText; try { m = (await r.json()).error ?? m; } catch {} throw Object.assign(new Error(m), { status: r.status, place: true }); }
        return raw ? new Uint8Array(await r.arrayBuffer()) : r.json();
      };
      try {
        const mt = await get(`/v1/vault/objects/${o.object_id}`, false);
        // The header's core is bound to the file id; its owner is the person who stored it, and
        // the receipt must be theirs for this very file.
        if ((await F.objectId(mt.header)) !== o.object_id) throw new Error("The file does not match its link.");
        const owner = mt.header.owner;
        const rc = mt.receipt?.body;
        if (!owner || rc?.object_id !== o.object_id || rc?.owner !== owner || (pkg.by != null && pkg.by !== owner)) throw new Error("The file does not match its link.");
        const ctx = await F.contextFromKey(mt.header, fk.slice());
        try {
          const r = await readObject({ get, id: o.object_id, mt, ctx, onProgress, sink });
          return { ...r, name: pkg.name, mime: pkg.mime, size: pkg.size, owner, receipt: mt.receipt, owner_cert: mt.owner_cert, expires_at: o.expires_at, downloads_left: o.downloads_left };
        } finally { F.wipeContext(ctx); }
      } catch (e) { lastErr = e; }
    }
    throw lastErr ?? new Error("No storage place could serve this file. Try again in a minute.");
  } finally { wipe(key); }
}
