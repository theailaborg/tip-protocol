// tipv1 file format (see ../SPEC.md). Encrypts one file version for any number of people.
import { te, randomBytes, concat, equal, wipe, b64, unb64, canon, sha256, hkdf, hmac, gcmKey, gcmSeal, gcmOpen, ctrKey, ctrXor, u64be, readU64be } from "./util.js";
import { kem } from "./pq.js";

export const VERSION = 1;
export const SEG_SMALL = 1 << 20;          // 1 MiB
export const SEG_LARGE = 4 << 20;          // 4 MiB, used above 1 GiB
export const LARGE_FROM = 1 << 30;
export const TAG = 16;
export const MAX_PLAINTEXT = 64 * 2 ** 30; // 64 GiB hard ceiling for v1
const SUITES = { [SEG_SMALL]: "tipv1-xwing-aes256gcm-1m", [SEG_LARGE]: "tipv1-xwing-aes256gcm-4m" };

// Padme (Nikitin et al., PETS 2019): rounds sizes so at most O(log log L) bits leak.
export function padme(L) {
  if (L < 2) return L;
  const E = Math.floor(Math.log2(L)), S = Math.floor(Math.log2(E)) + 1;
  const z = E - S; const unit = 2 ** z;
  return Math.ceil(L / unit) * unit;
}

// What a place counts for each file beyond its stored bytes (record, history, index), shared by
// places (server/store-fs.js) and the audit service's room checks (SPEC section 16).
export const OBJECT_OVERHEAD = 96 * 1024;
export function plan(plainLen) {
  if (!Number.isSafeInteger(plainLen) || plainLen < 0 || plainLen > MAX_PLAINTEXT) throw new Error("bad length");
  const seg = plainLen > LARGE_FROM ? SEG_LARGE : SEG_SMALL;
  const bodyLen = padme(plainLen + 8);
  const n = Math.max(1, Math.ceil(bodyLen / seg));
  const segPlainLen = (i) => (i < n - 1 ? seg : bodyLen - seg * (n - 1));
  const storedLen = bodyLen + TAG * n;
  return { seg, bodyLen, n, segPlainLen, storedLen, suite: SUITES[seg] };
}

export function nonce(i, last) {
  if (!Number.isSafeInteger(i) || i < 0) throw new Error("bad segment index");
  const n = new Uint8Array(12);
  let x = BigInt(i);
  for (let k = 10; k >= 0; k--) { n[k] = Number(x & 255n); x >>= 8n; }
  n[11] = last ? 1 : 0;
  return n;
}

// The owner's TIP-ID is part of the core, so the object id depends on the owner and nobody
// else can take that id at a place (security review round 2, M6).
const coreOf = (h) => ({ v: h.v, suite: h.suite, seg: h.seg, salt: h.salt, fid: h.fid, kc: h.kc, ...(h.owner != null ? { owner: h.owner } : {}) });
export const coreCanon = (h) => canon(coreOf(h));
export async function coreHash(h) { return sha256("tip-vault core v1|" + coreCanon(h)); }
export async function objectId(h) { return b64((await coreHash(h)).subarray(0, 18)); }
const stanzaCanon = (h) => canon(h.stanzas);
async function headerMac(h, fk) { return hmac(await hkdf(fk, unb64(h.salt), "tip-vault header v1"), coreCanon(h) + "|" + stanzaCanon(h)); }

export async function symKid(ownerKey) { return "sym:" + b64((await sha256(concat(te.encode("tip-vault owner kid v1"), ownerKey))).subarray(0, 16)); }
export async function kemKid(pub) { return "xw:" + b64((await sha256(pub)).subarray(0, 16)); }
export async function ownerRecipient(ownerKey) { return { type: "sym", key: ownerKey, kid: await symKid(ownerKey) }; }
export async function kemRecipient(pub) { return { type: "xwing", pub, kid: await kemKid(pub) }; }

async function wrap(rcpt, fk, salt) {
  const iv = randomBytes(12);
  if (rcpt.type === "sym") {
    const kek = await hkdf(rcpt.key, salt, "tip-vault owner wrap v1|" + rcpt.kid);
    return { t: "sym", kid: rcpt.kid, iv: b64(iv), wk: b64(await gcmSeal(kek, iv, fk, te.encode(rcpt.kid))) };
  }
  if (rcpt.type === "xwing") {
    const { ct, ss } = kem.encapsulate(rcpt.pub);
    const kek = await hkdf(ss, salt, "tip-vault wrap v1|" + rcpt.kid + "|" + b64(await sha256(ct)));
    wipe(ss);
    return { t: "xwing", kid: rcpt.kid, kem: b64(ct), iv: b64(iv), wk: b64(await gcmSeal(kek, iv, fk, te.encode(rcpt.kid))) };
  }
  throw new Error("unknown recipient type");
}

// An identity that can open files: { type:"sym", key, kid } for the owner, or
// { type:"xwing", pub, sk, kid } for someone a file was shared with.
// Every lock uses a 96-bit AES-GCM nonce; any other length is refused before it is used.
function checkIv(st) { let iv; try { iv = unb64(st?.iv); } catch { iv = null; } if (!iv || iv.length !== 12) throw new Error("bad lock iv"); }
async function unwrapStanza(st, me, salt) {
  checkIv(st);
  if (st.t === "sym" && me.type === "sym") {
    const kek = await hkdf(me.key, salt, "tip-vault owner wrap v1|" + st.kid);
    return gcmOpen(kek, unb64(st.iv), unb64(st.wk), te.encode(st.kid));
  }
  if (st.t === "xwing" && me.type === "xwing") {
    const ct = unb64(st.kem); const ss = kem.decapsulate(ct, me.sk);
    const kek = await hkdf(ss, salt, "tip-vault wrap v1|" + st.kid + "|" + b64(await sha256(ct)));
    wipe(ss);
    return gcmOpen(kek, unb64(st.iv), unb64(st.wk), te.encode(st.kid));
  }
  throw new Error("stanza type does not match identity");
}

export function checkHeaderShape(h) {
  if (!h || h.v !== VERSION) throw new Error("unsupported version");
  if (SUITES[h.seg] !== h.suite) throw new Error("unsupported suite");
  for (const f of ["salt", "fid", "kc", "mac"]) unb64(h[f]);
  if (unb64(h.salt).length !== 32 || unb64(h.fid).length !== 16 || unb64(h.kc).length !== 32 || unb64(h.mac).length !== 32) throw new Error("bad header field length");
  if (!Array.isArray(h.stanzas) || h.stanzas.length === 0 || h.stanzas.length > 256) throw new Error("bad stanza list");
  if (h.owner != null && (typeof h.owner !== "string" || h.owner.length > 128)) throw new Error("bad owner");
  const kids = new Set(); for (const s of h.stanzas) { if (kids.has(s.kid)) throw new Error("duplicate stanza"); kids.add(s.kid); checkIv(s); }
}

async function fileContext(h, fk) {
  const salt = unb64(h.salt);
  const kc = await hkdf(fk, salt, "tip-vault commit v1");
  if (!equal(kc, unb64(h.kc))) throw new Error("key commitment mismatch");
  if (!equal(await headerMac(h, fk), unb64(h.mac))) throw new Error("header altered");
  const pk = await hkdf(fk, salt, "tip-vault payload v1");
  const payloadKey = await gcmKey(pk); wipe(pk);
  return { header: h, salt, fk, payloadKey, aad: await coreHash(h), seg: h.seg };
}

// Start a new file version. Returns { header, ctx }. ctx.fk is the file key: keep it only
// as long as needed and pass it to wipeContext() when done.
export async function createFile(plainLen, recipients, { owner } = {}) {
  if (!recipients.length) throw new Error("at least one recipient");
  const p = plan(plainLen);
  const fk = randomBytes(32), salt = randomBytes(32);
  const h = { v: VERSION, suite: p.suite, seg: p.seg, salt: b64(salt), fid: b64(randomBytes(16)), kc: b64(await hkdf(fk, salt, "tip-vault commit v1")), ...(owner != null ? { owner } : {}), stanzas: [] };
  for (const r of recipients) h.stanzas.push(await wrap(r, fk, salt));
  h.mac = b64(await headerMac(h, fk));
  return { header: h, ctx: await fileContext(h, fk), plan: p };
}

// extra: locks kept outside the header (a recipient's own symmetric lock, stored with its
// grant so recipients never change the shared header). The header seal is still checked.
export async function openHeader(h, me, { extra = [] } = {}) {
  checkHeaderShape(h);
  const st = extra.find((s) => s?.kid === me.kid && s.t === me.type) ?? h.stanzas.find((s) => s.kid === me.kid);
  if (!st) throw new Error("not a recipient");
  const fk = await unwrapStanza(st, me, unb64(h.salt));
  try { return await fileContext(h, fk); } catch (e) { wipe(fk); throw e; }
}

export function wipeContext(ctx) { wipe(ctx.fk); }
// A file's context from its file key and the header's core alone (a share link carries the key,
// not a lock, and places serve link holders no locks). The caller checks objectId(h) against
// the expected file id first: that binds the core, key commitment included.
export async function contextFromKey(h, fk) {
  if (!h || h.v !== VERSION || SUITES[h.seg] !== h.suite) throw new Error("unsupported header");
  if (unb64(h.salt).length !== 32 || unb64(h.fid).length !== 16 || unb64(h.kc).length !== 32) throw new Error("bad header field length");
  if (h.owner != null && (typeof h.owner !== "string" || h.owner.length > 128)) throw new Error("bad owner");
  const salt = unb64(h.salt);
  if (!equal(await hkdf(fk, salt, "tip-vault commit v1"), unb64(h.kc))) throw new Error("key commitment mismatch");
  const pk = await hkdf(fk, salt, "tip-vault payload v1");
  const payloadKey = await gcmKey(pk); wipe(pk);
  return { header: h, salt, fk, payloadKey, aad: await coreHash(h), seg: h.seg };
}
export const headerCore = (h) => coreOf(h);

// Plaintext of segment i is a slice of body = u64 length || data || zero padding.
export async function bodySegment(p, i, plainLen, readData) {
  const start = i * p.seg, end = start + p.segPlainLen(i);
  const out = new Uint8Array(end - start);
  if (start < 8) out.set(u64be(plainLen).subarray(start, Math.min(8, end)), 0);
  const ds = Math.max(start, 8) - 8, de = Math.min(end - 8, plainLen);
  if (de > ds) out.set(await readData(ds, de), Math.max(start, 8) - start);
  return out;
}

export async function sealSegment(ctx, i, n, pt) {
  return gcmSeal(ctx.payloadKey, nonce(i, i === n - 1), pt, ctx.aad);
}

export async function openSegment(ctx, i, n, ct) {
  if (ct.length < TAG + 1 || ct.length > ctx.seg + TAG) throw new Error("bad segment length");
  if (i < n - 1 && ct.length !== ctx.seg + TAG) throw new Error("bad segment length");
  return gcmOpen(ctx.payloadKey, nonce(i, i === n - 1), ct, ctx.aad);
}

// After opening the last segment, check the length prefix, padding and total size so a
// file with trailing or missing bytes is refused.
export function finish(firstSegPlain, lastSegPlain, n, seg) {
  const L = readU64be(firstSegPlain, 0);
  const bodyLen = seg * (n - 1) + lastSegPlain.length;
  if (padme(L + 8) !== bodyLen) throw new Error("length does not match the padded size");
  const padStart = L + 8 - seg * (n - 1);
  for (let k = Math.max(0, padStart); k < lastSegPlain.length; k++) if (lastSegPlain[k] !== 0) throw new Error("bad padding");
  return L;
}

// Padding may span several segments of a large file; every byte after the data is zero.
export function checkPadding(i, pt, L, seg) {
  const start = i * seg, padStart = L + 8;
  for (let k = Math.max(0, padStart - start); k < pt.length; k++) if (pt[k] !== 0) throw new Error("bad padding");
}
// A lock for one more person, made by anyone holding the file key (used for own locks).
export async function lockFor(ctx, rcpt) { return wrap(rcpt, ctx.fk, ctx.salt); }

// Whole-file helpers for small files and tests.
export async function sealBytes(data, recipients) {
  const { header, ctx, plan: p } = await createFile(data.length, recipients);
  const segments = [];
  for (let i = 0; i < p.n; i++) segments.push(await sealSegment(ctx, i, p.n, await bodySegment(p, i, data.length, (a, b) => data.subarray(a, b))));
  return { header, segments, ctx };
}
export async function openBytes(obj, me) {
  const ctx = await openHeader(obj.header, me);
  try {
    const n = obj.segments.length; if (n < 1) throw new Error("no segments");
    const parts = [];
    for (let i = 0; i < n; i++) parts.push(await openSegment(ctx, i, n, obj.segments[i]));
    const L = finish(parts[0], parts[n - 1], n, ctx.seg);
    parts.forEach((pt, i) => checkPadding(i, pt, L, ctx.seg));
    return concat(...parts).subarray(8, 8 + L);
  } finally { wipeContext(ctx); }
}

// Add or remove people without touching any segment. Needs the file key (owner or a
// recipient); the access decision itself rests on owner-signed grants (grants.js).
export async function rewriteStanzas(ctx, { add = [], removeKids = [] }) {
  const h = structuredClone(ctx.header);
  h.stanzas = h.stanzas.filter((s) => !removeKids.includes(s.kid));
  for (const r of add) { if (h.stanzas.some((s) => s.kid === r.kid)) continue; h.stanzas.push(await wrap(r, ctx.fk, ctx.salt)); }
  if (!h.stanzas.length) throw new Error("a file needs at least one recipient");
  h.mac = b64(await headerMac(h, ctx.fk));
  return h;
}

// Encrypted file record (name, type, exact size, tags). Thumbnails are a separate object.
// v2: the record is padded to a fixed bucket, so its size does not give away the length of
// the file name (review A, CR-A-2). body = u32(len) || canon(meta) || zero padding.
export const RECORD_BUCKETS = [1024, 4096, 16384, 65536, 262144, 524288];
export async function sealRecord(ctx, meta) {
  const json = te.encode(canon(meta));
  const bucket = RECORD_BUCKETS.find((b) => json.length + 4 <= b); if (!bucket) throw new Error("file record too large");
  const body = new Uint8Array(bucket); new DataView(body.buffer).setUint32(0, json.length); body.set(json, 4);
  const iv = randomBytes(12);
  const k = await hkdf(ctx.fk, ctx.salt, "tip-vault record v2");
  return { iv: b64(iv), ct: b64(await gcmSeal(k, iv, body, te.encode("record|" + ctx.header.fid))) };
}
export async function openRecord(ctx, rec) {
  const k = await hkdf(ctx.fk, ctx.salt, "tip-vault record v2");
  const body = await gcmOpen(k, unb64(rec.iv), unb64(rec.ct), te.encode("record|" + ctx.header.fid));
  if (!RECORD_BUCKETS.includes(body.length)) throw new Error("bad file record");
  const len = new DataView(body.buffer, body.byteOffset).getUint32(0);
  if (len > body.length - 4 || body.subarray(4 + len).some((x) => x !== 0)) throw new Error("bad file record");
  return JSON.parse(new TextDecoder().decode(body.subarray(4, 4 + len)));
}

// Thumbnail: padded to 16 KiB or 64 KiB so its size says little.
export async function sealThumb(ctx, bytes) {
  if (bytes.length > 65536 - 4) throw new Error("thumbnail too large");
  const bucket = bytes.length + 4 <= 16384 ? 16384 : 65536;
  const body = new Uint8Array(bucket); new DataView(body.buffer).setUint32(0, bytes.length); body.set(bytes, 4);
  const iv = randomBytes(12); const k = await hkdf(ctx.fk, ctx.salt, "tip-vault thumb v1");
  return concat(iv, await gcmSeal(k, iv, body, te.encode("thumb|" + ctx.header.fid)));
}
export async function openThumb(ctx, blob) {
  const k = await hkdf(ctx.fk, ctx.salt, "tip-vault thumb v1");
  const body = await gcmOpen(k, blob.subarray(0, 12), blob.subarray(12), te.encode("thumb|" + ctx.header.fid));
  const len = new DataView(body.buffer, body.byteOffset).getUint32(0);
  if (len > body.length - 4) throw new Error("bad thumbnail");
  return body.subarray(4, 4 + len);
}

// Per-place outer seal (spec section 6). The key comes from the file key and the slot, so
// anyone who can open the file can unseal any single copy; places never hold it.
export async function placeKeyRaw(ctx, slot) { return hkdf(ctx.fk, ctx.salt, "tip-vault place seal v1|" + slot); }
export async function placeSealer(rawKey) {
  const k = await ctrKey(rawKey);
  return async (i, bytes) => { const ctr = new Uint8Array(16); ctr.set(nonce(i, false).subarray(0, 11), 1); return ctrXor(k, ctr, bytes); };
}

export const randomId16 = () => randomBytes(16);
export { b64, unb64 };
