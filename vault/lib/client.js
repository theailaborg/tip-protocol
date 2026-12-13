// TIP Vault client. Used by the browser vault page, the tests and the audit service.
// Every call is signed by the device key; file keys never leave the client.
import * as F from "./format.js";
import { createLeafBuilder, levelsFromLeaves, rootOf } from "./merkle.js";
import { signRequest } from "./request.js";
import { receipt as RECEIPT, grant as GRANT, headerUpdate as HDR, library as LIB, tombstone as TOMB, selfLock as SELF, headerHash, libraryRoot } from "./signed.js";
import { te, b64, unb64, sha256, canon, readU64be } from "./util.js";
import { kem } from "./pq.js";
import { verifyDeviceCert } from "./keys.js";

export function createClient({ tipId, deviceSk, cert, fetchImpl = globalThis.fetch.bind(globalThis), service = false, timeoutMs = 0 }) {
  async function call(place, method, path, body, { raw = false, okStatuses = [200, 201] } = {}) {
    const bytes = body == null ? null : body instanceof Uint8Array ? body : te.encode(JSON.stringify(body));
    // aud names the service (the place id, "audit" or "keylog"), so a request cannot be replayed elsewhere.
    const h = await signRequest({ method, path, body: bytes ?? new Uint8Array(0), deviceSk, cert: service ? { service: true } : cert, aud: place.aud ?? place.id ?? "" });
    if (service) { h["x-tip-vault-service"] = "audit"; delete h["x-tip-vault-cert"]; }
    if (bytes && !(body instanceof Uint8Array)) h["content-type"] = "application/json";
    const r = await fetchImpl(place.url + path, { method, headers: h, body: bytes, ...(timeoutMs ? { signal: AbortSignal.timeout(timeoutMs) } : {}) });
    if (!okStatuses.includes(r.status)) { let msg = r.statusText; try { msg = (await r.json()).error ?? msg; } catch {} throw Object.assign(new Error(msg), { status: r.status }); }
    return raw ? new Uint8Array(await r.arrayBuffer()) : r.json();
  }

  // Upload one file to one place (the primary). readData(start, end) returns bytes of the
  // plaintext; it is called segment by segment so a 25 GB file never sits in memory.
  async function upload({ place, slot = 0, length, readData, recipients, meta, thumb, onProgress, places = [], now = Date.now() }) {
    const { header, ctx, plan: p } = await F.createFile(length, recipients, { owner: tipId });
    try {
      const id = await F.objectId(header);
      const sealer = await F.placeSealer(await F.placeKeyRaw(ctx, slot));
      const record = await F.sealRecord(ctx, meta ?? {});
      await call(place, "POST", "/v1/vault/objects", { object_id: id, header, record, slot, n: p.n, stored_len: p.storedLen, places });
      // One pass: lock, seal for this place, hash, send, drop. Memory stays at one segment
      // plus 32 bytes per 64 KiB, so a 25 GB file never sits in memory.
      const unsealedLeaves = createLeafBuilder(), storedLeaves = createLeafBuilder();
      for (let i = 0; i < p.n; i++) {
        const ct = await F.sealSegment(ctx, i, p.n, await F.bodySegment(p, i, length, readData));
        await unsealedLeaves.push(ct);
        const stored = await sealer(i, ct); await storedLeaves.push(stored);
        await call(place, "PUT", `/v1/vault/objects/${id}/segments/${i}`, stored);
        onProgress?.({ phase: "send", done: i + 1, total: p.n });
      }
      const unsealedRoot = await rootOf(await levelsFromLeaves(await unsealedLeaves.finish()));
      const placeRoot = await rootOf(await levelsFromLeaves(await storedLeaves.finish()));
      if (thumb) await call(place, "PUT", `/v1/vault/objects/${id}/thumb`, await F.sealThumb(ctx, thumb));
      const receipt = RECEIPT.sign({ t: "tip-vault-receipt", v: 1, object_id: id, owner: tipId, core_hash: b64(await F.coreHash(header)), suite: header.suite, stored_len: p.storedLen, n: p.n, unsealed_root: b64(unsealedRoot), record_hash: b64(await sha256(canon(record))), header_hash: await headerHash(header), created_at: now }, deviceSk);
      await call(place, "POST", `/v1/vault/objects/${id}/complete`, { receipt, place_root: b64(placeRoot) });
      // Seal keys for the audit service, so it can copy and audit without the file key.
      const sealKeys = {}; for (let s = 0; s < 8; s++) sealKeys[s] = b64(await F.placeKeyRaw(ctx, s));
      return { object_id: id, header, receipt, record, n: p.n, stored_len: p.storedLen, unsealed_root: b64(unsealedRoot), sealKeys };
    } finally { F.wipeContext(ctx); }
  }

  async function meta(place, id) { return call(place, "GET", `/v1/vault/objects/${id}`); }

  // Download and open from one place. Works from any single place on its own.
  // identity may be one identity or a list (owner lock first, then share lock). A person a
  // file is shared with may also hold their own lock, kept beside their grant (never in the
  // shared header, which only the owner changes).
  const ownLocks = (mt) => (mt.grants ?? []).filter((g) => g.grant?.body?.to_tip_id === tipId && g.self_lock).map((g) => g.self_lock.lock.body.stanza);
  const pick = (mt, identity) => {
    const list = Array.isArray(identity) ? identity : [identity]; const extra = ownLocks(mt);
    return list.find((x) => extra.some((s) => s.kid === x.kid)) ?? list.find((x) => mt.header.stanzas.some((s) => s.kid === x.kid)) ?? list[0];
  };
  const openMeta = (mt, identity) => F.openHeader(mt.header, pick(mt, identity), { extra: ownLocks(mt) });

  // sink(bytes) receives the file in order, so a large file can go straight to disk. Without
  // a sink the file is gathered into one buffer of its exact length.
  async function download({ place, id, identity, onProgress, sink }) {
    const mt = await meta(place, id);
    const ctx = await openMeta(mt, identity);
    try {
      const unseal = await F.placeSealer(await F.placeKeyRaw(ctx, mt.slot));
      let L = -1, out = null, written = 0, first = null, last = null;
      for (let i = 0; i < mt.n; i++) {
        const stored = await call(place, "GET", `/v1/vault/objects/${id}/segments/${i}`, null, { raw: true });
        const pt = await F.openSegment(ctx, i, mt.n, await unseal(i, stored));
        if (i === 0) { first = pt; L = readU64be(pt, 0); if (L > mt.n * ctx.seg) throw new Error("bad length"); if (!sink) out = new Uint8Array(L); }
        if (i === mt.n - 1) last = pt;
        F.checkPadding(i, pt, L, ctx.seg);
        const start = i * ctx.seg, from = Math.max(0, 8 - start), to = Math.min(pt.length, L + 8 - start);
        if (to > from) { const chunk = pt.subarray(from, to); if (sink) await sink(chunk); else out.set(chunk, written); written += chunk.length; }
        onProgress?.({ done: i + 1, total: mt.n });
      }
      if (F.finish(first, last, mt.n, ctx.seg) !== L || written !== L) throw new Error("length mismatch");
      const record = await F.openRecord(ctx, mt.record);
      let thumb = null; if (mt.has_thumb) thumb = await F.openThumb(ctx, await call(place, "GET", `/v1/vault/objects/${id}/thumb`, null, { raw: true }));
      return { data: out, length: L, record, thumb, meta: mt };
    } finally { F.wipeContext(ctx); }
  }

  async function thumb(place, id, identity) {
    const mt = await meta(place, id); if (!mt.has_thumb) return null;
    const blob = await call(place, "GET", `/v1/vault/objects/${id}/thumb`, null, { raw: true });
    const ctx = await openMeta(mt, identity);
    try { return await F.openThumb(ctx, blob); } finally { F.wipeContext(ctx); }
  }

  async function record(place, id, identity) {
    const mt = await meta(place, id); const ctx = await openMeta(mt, identity);
    try { return { record: await F.openRecord(ctx, mt.record), meta: mt }; } finally { F.wipeContext(ctx); }
  }

  // Header change by the owner, signed, sent to every place. The counter stops replays.
  async function pushHeader(places, id, newHeader, prev) {
    const update = HDR.sign({ t: "tip-vault-header", v: 1, object_id: id, header_hash: await headerHash(newHeader), prev_header_hash: prev.header_hash ?? await headerHash(prev.header), counter: prev.header_counter + 1, at: Date.now() }, deviceSk);
    return Promise.all(places.map((pl) => call(pl, "PUT", `/v1/vault/objects/${id}/header`, { header: newHeader, update }).then(() => ({ place: pl.id, ok: true }), (e) => ({ place: pl.id, ok: false, error: e.message }))));
  }
  const toAll = (places, path, body) => Promise.all(places.map((pl) => call(pl, "POST", path, body).then(() => ({ place: pl.id, ok: true }), (e) => ({ place: pl.id, ok: false, error: e.message }))));

  // Share with another TIP-ID: one new lock plus an owner-signed grant.
  async function share({ places, id, owner, recipientTipId, recipientKemPub }) {
    const mt = await meta(places[0], id);
    const ctx = await F.openHeader(mt.header, owner);
    try {
      const r = await F.kemRecipient(recipientKemPub);
      const h = await F.rewriteStanzas(ctx, { add: [r] });
      const st = h.stanzas.find((s) => s.kid === r.kid);
      const g = GRANT.sign({ t: "tip-vault-grant", v: 1, object_id: id, owner: tipId, to_tip_id: recipientTipId, to_kid: r.kid, stanza_hash: b64(await sha256(canon(st))), perms: "read", issued_at: Date.now() }, deviceSk);
      const hres = await pushHeader(places, id, h, { header: mt.header, header_counter: mt.header_counter });
      const gres = await toAll(places, `/v1/vault/objects/${id}/grants`, { grant: g });
      return { grant: g, header: hres, grants: gres };
    } finally { F.wipeContext(ctx); }
  }

  // Remove someone: a signed removal (a grant with perms "none") that beats the older grant
  // everywhere, plus their lock out of the header. Copies they already saved stay theirs.
  async function unshare({ places, id, owner, recipientTipId }) {
    const mt = await meta(places[0], id);
    const g = mt.grants.find((x) => x.grant.body.to_tip_id === recipientTipId);
    const removal = GRANT.sign({ t: "tip-vault-grant", v: 1, object_id: id, owner: tipId, to_tip_id: recipientTipId, to_kid: g?.grant.body.to_kid ?? "", stanza_hash: "", perms: "none", issued_at: Math.max(Date.now(), (g?.grant.body.issued_at ?? 0) + 1) }, deviceSk);
    const gres = await toAll(places, `/v1/vault/objects/${id}/grants`, { grant: removal });
    const ctx = await F.openHeader(mt.header, owner);
    try {
      const kids = [g?.grant.body.to_kid].filter((k) => k && mt.header.stanzas.some((s) => s.kid === k));
      const hres = kids.length ? await pushHeader(places, id, await F.rewriteStanzas(ctx, { removeKids: kids }), { header: mt.header, header_counter: mt.header_counter }) : [];
      return { removal, grants: gres, header: hres };
    } finally { F.wipeContext(ctx); }
  }

  // Recipient, on first open: add its own symmetric lock beside its grant, so the file stays
  // open after the recipient changes its sharing key. The shared header is not touched.
  async function adoptShare({ places, id, shareIdentity, ownKey }) {
    const mt = await meta(places[0], id);
    if (ownLocks(mt).length) return { changed: false };
    const ctx = await F.openHeader(mt.header, shareIdentity);
    try {
      const me = await F.ownerRecipient(ownKey);
      const stanza = await F.lockFor(ctx, me);
      const lock = SELF.sign({ t: "tip-vault-self-lock", v: 1, object_id: id, to_tip_id: tipId, stanza, at: Date.now() }, deviceSk);
      return { changed: true, results: await toAll(places, `/v1/vault/objects/${id}/self-lock`, { lock }) };
    } finally { F.wipeContext(ctx); }
  }

  // Delete: the owner's signed tombstone. Returned so the caller can also hand it to the
  // audit service, which spreads it to every copy.
  async function remove({ places, id }) {
    const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: id, owner: tipId, at: Date.now() }, deviceSk);
    const results = await Promise.all(places.map((pl) => call(pl, "DELETE", `/v1/vault/objects/${id}`, { tombstone: t }).then((r) => ({ place: pl.id, ok: true, purge_after: r.purge_after }), (e) => ({ place: pl.id, ok: false, error: e.message }))));
    return Object.assign(results, { tombstone: t });
  }

  async function library(place) { return call(place, "GET", "/v1/vault/library"); }
  async function signLibrary(place, counter) {
    const lib = await library(place);
    const root = await libraryRoot(lib.objects.map((o) => ({ object_id: o.object_id, header_hash: o.header_hash, deleted: o.deleted })));
    const state = LIB.sign({ t: "tip-vault-library", v: 1, owner: tipId, counter, root, at: Date.now() }, deviceSk);
    await call(place, "PUT", "/v1/vault/library", { state });
    return state;
  }

  async function putAccount(place, record) { return call(place, "PUT", "/v1/vault/account", { record }); }

  return { call, upload, download, record, thumb, meta, share, unshare, adoptShare, remove, library, signLibrary, putAccount, pushHeader };
}

// The encrypted account record is readable without sign-in (recovery with the code alone).
export async function fetchAccount(placeUrl, tipId, fetchImpl = fetch) {
  const r = await fetchImpl(`${placeUrl}/v1/vault/account/${encodeURIComponent(tipId)}`);
  if (r.status === 404) return null; if (!r.ok) throw new Error("account lookup failed");
  return (await r.json()).record;
}

// Wrap the per-slot seal keys to the audit service's X-Wing key.
export async function wrapSealKeysForAudit(sealKeys, auditKemPub) {
  const { ct, ss } = kem.encapsulate(auditKemPub);
  const { hkdf, gcmSeal, randomBytes } = await import("./util.js");
  const k = await hkdf(ss, new Uint8Array(32), "tip-vault audit seal keys v1"); const iv = randomBytes(12);
  return { kem: b64(ct), iv: b64(iv), ct: b64(await gcmSeal(k, iv, te.encode(JSON.stringify(sealKeys)), te.encode("audit"))) };
}
export async function unwrapSealKeysForAudit(w, auditKemSk) {
  const { hkdf, gcmOpen } = await import("./util.js");
  const ss = kem.decapsulate(unb64(w.kem), auditKemSk);
  const k = await hkdf(ss, new Uint8Array(32), "tip-vault audit seal keys v1");
  return JSON.parse(new TextDecoder().decode(await gcmOpen(k, unb64(w.iv), unb64(w.ct), te.encode("audit"))));
}

// For a file shared with me: did the person named as owner really store it and really share it
// with me? Checks the owner's receipt and the grant against the owner's TIP-ID key, so a place
// cannot label a file it made itself as coming from someone else (security review M10).
export async function checkSharedFile(mt, ownerPub, myTipId) {
  try {
    const rc = mt.receipt; const at = rc?.body?.created_at;
    const cv = await verifyDeviceCert(mt.owner_cert, ownerPub, at);
    if (!cv.ok || cv.tipId !== mt.owner || !RECEIPT.verify(rc, cv.devicePub) || rc.body.owner !== mt.owner || rc.body.object_id !== mt.object_id) return false;
    const g = (mt.grants ?? []).find((x) => x.grant?.body?.to_tip_id === myTipId && x.grant.body.perms === "read");
    if (!g) return false;
    const gv = await verifyDeviceCert(g.cert, ownerPub, g.grant.body.issued_at);
    return gv.ok && gv.tipId === mt.owner && GRANT.verify(g.grant, gv.devicePub) && g.grant.body.owner === mt.owner && g.grant.body.object_id === mt.object_id;
  } catch { return false; }
}
