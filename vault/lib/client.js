// TIP Vault client. Used by the browser vault page, the tests and the audit service.
// Every call is signed by the device key; file keys never leave the client.
import * as F from "./format.js";
import { createLeafBuilder, levelsFromLeaves, rootOf } from "./merkle.js";
import { signRequest } from "./request.js";
import { receipt as RECEIPT, grant as GRANT, headerUpdate as HDR, library as LIB, tombstone as TOMB, headerHash, libraryRoot } from "./signed.js";
import { te, b64, unb64, concat, sha256, canon } from "./util.js";
import { kem } from "./pq.js";

export function createClient({ tipId, deviceSk, cert, fetchImpl = globalThis.fetch.bind(globalThis), service = false }) {
  async function call(place, method, path, body, { raw = false, okStatuses = [200, 201] } = {}) {
    const bytes = body == null ? null : body instanceof Uint8Array ? body : te.encode(JSON.stringify(body));
    const h = await signRequest({ method, path, body: bytes ?? new Uint8Array(0), deviceSk, cert: service ? { service: true } : cert });
    if (service) { h["x-tip-vault-service"] = "audit"; delete h["x-tip-vault-cert"]; }
    if (bytes && !(body instanceof Uint8Array)) h["content-type"] = "application/json";
    const r = await fetchImpl(place.url + path, { method, headers: h, body: bytes });
    if (!okStatuses.includes(r.status)) { let msg = r.statusText; try { msg = (await r.json()).error ?? msg; } catch {} throw Object.assign(new Error(msg), { status: r.status }); }
    return raw ? new Uint8Array(await r.arrayBuffer()) : r.json();
  }

  // Upload one file to one place (the primary). readData(start, end) returns bytes of the
  // plaintext; it is called segment by segment so a 25 GB file never sits in memory.
  async function upload({ place, slot = 0, length, readData, recipients, meta, thumb, onProgress, places = [], now = Date.now() }) {
    const { header, ctx, plan: p } = await F.createFile(length, recipients);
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
      const receipt = RECEIPT.sign({ t: "tip-vault-receipt", v: 1, object_id: id, owner: tipId, core_hash: b64(await F.coreHash(header)), suite: header.suite, stored_len: p.storedLen, n: p.n, unsealed_root: b64(unsealedRoot), record_hash: b64(await sha256(canon(record))), created_at: now }, deviceSk);
      await call(place, "POST", `/v1/vault/objects/${id}/complete`, { receipt, place_root: b64(placeRoot) });
      // Seal keys for the audit service, so it can copy and audit without the file key.
      const sealKeys = {}; for (let s = 0; s < 8; s++) sealKeys[s] = b64(await F.placeKeyRaw(ctx, s));
      return { object_id: id, header, receipt, record, n: p.n, stored_len: p.storedLen, unsealed_root: b64(unsealedRoot), sealKeys };
    } finally { F.wipeContext(ctx); }
  }

  async function meta(place, id) { return call(place, "GET", `/v1/vault/objects/${id}`); }

  // Download and open from one place. Works from any single place on its own.
  // identity may be one identity or a list (owner lock first, then share lock); the one
  // whose lock is in the current header is used, so a lock swapped meanwhile still opens.
  const pick = (h, identity) => { const list = Array.isArray(identity) ? identity : [identity]; return list.find((x) => h.stanzas.some((s) => s.kid === x.kid)) ?? list[0]; };
  async function download({ place, id, identity, onProgress }) {
    const mt = await meta(place, id);
    const ctx = await F.openHeader(mt.header, pick(mt.header, identity));
    try {
      const unseal = await F.placeSealer(await F.placeKeyRaw(ctx, mt.slot));
      const parts = [];
      for (let i = 0; i < mt.n; i++) {
        const stored = await call(place, "GET", `/v1/vault/objects/${id}/segments/${i}`, null, { raw: true });
        parts.push(await F.openSegment(ctx, i, mt.n, await unseal(i, stored)));
        onProgress?.({ done: i + 1, total: mt.n });
      }
      const L = F.finish(parts[0], parts[mt.n - 1], mt.n, ctx.seg);
      const data = concat(...parts).subarray(8, 8 + L);
      const record = await F.openRecord(ctx, mt.record);
      let thumb = null; if (mt.has_thumb) thumb = await F.openThumb(ctx, await call(place, "GET", `/v1/vault/objects/${id}/thumb`, null, { raw: true }));
      return { data, record, thumb, meta: mt };
    } finally { F.wipeContext(ctx); }
  }

  async function record(place, id, identity) {
    const mt = await meta(place, id); const ctx = await F.openHeader(mt.header, pick(mt.header, identity));
    try { return { record: await F.openRecord(ctx, mt.record), meta: mt }; } finally { F.wipeContext(ctx); }
  }

  // Header change, signed, sent to every place. The counter stops replays and races.
  async function pushHeader(places, id, newHeader, prev) {
    const update = HDR.sign({ t: "tip-vault-header", v: 1, object_id: id, header_hash: await headerHash(newHeader), prev_header_hash: prev.header_hash ?? await headerHash(prev.header), counter: prev.header_counter + 1, at: Date.now() }, deviceSk);
    const out = [];
    for (const pl of places) out.push(await call(pl, "PUT", `/v1/vault/objects/${id}/header`, { header: newHeader, update }).then(() => ({ place: pl.id, ok: true }), (e) => ({ place: pl.id, ok: false, error: e.message })));
    return out;
  }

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
      for (const pl of places) await call(pl, "POST", `/v1/vault/objects/${id}/grants`, { grant: g }).catch(() => {});
      return { grant: g, header: hres };
    } finally { F.wipeContext(ctx); }
  }

  // Remove someone: drop their grant and their lock. Copies they already saved stay theirs.
  async function unshare({ places, id, owner, recipientTipId }) {
    const mt = await meta(places[0], id);
    const g = mt.grants.find((x) => x.grant.body.to_tip_id === recipientTipId);
    const ctx = await F.openHeader(mt.header, owner);
    try {
      const kids = [g?.grant.body.to_kid, g?.rewrapped_kid].filter(Boolean);
      const h = await F.rewriteStanzas(ctx, { removeKids: kids });
      await pushHeader(places, id, h, { header: mt.header, header_counter: mt.header_counter });
      for (const pl of places) await call(pl, "DELETE", `/v1/vault/objects/${id}/grants/${encodeURIComponent(recipientTipId)}`, {}).catch(() => {});
    } finally { F.wipeContext(ctx); }
  }

  // Recipient, on first open: replace the X-Wing lock with its own symmetric lock.
  async function adoptShare({ places, id, shareIdentity, ownKey }) {
    const mt = await meta(places[0], id);
    if (!mt.header.stanzas.some((s) => s.kid === shareIdentity.kid)) return { changed: false };
    const ctx = await F.openHeader(mt.header, shareIdentity);
    try {
      const me = await F.ownerRecipient(ownKey);
      const h = await F.rewriteStanzas(ctx, { add: [me], removeKids: [shareIdentity.kid] });
      return { changed: true, results: await pushHeader(places, id, h, { header: mt.header, header_counter: mt.header_counter }) };
    } finally { F.wipeContext(ctx); }
  }

  async function remove({ places, id }) {
    const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: id, owner: tipId, at: Date.now() }, deviceSk);
    const out = [];
    for (const pl of places) out.push(await call(pl, "DELETE", `/v1/vault/objects/${id}`, { tombstone: t }).then((r) => ({ place: pl.id, ok: true, purge_after: r.purge_after }), (e) => ({ place: pl.id, ok: false, error: e.message })));
    return out;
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

  return { call, upload, download, record, meta, share, unshare, adoptShare, remove, library, signLibrary, putAccount, pushHeader };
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
