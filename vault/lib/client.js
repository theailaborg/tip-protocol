// TIP Vault client. Used by the browser vault page, the tests and the audit service.
// Every call is signed by the device key; file keys never leave the client.
import { asRing } from "./rotation.js";
import * as F from "./format.js";
import { createLeafBuilder, levelsFromLeaves, rootOf, segmentHash, segmentTableHash } from "./merkle.js";
import { signRequest } from "./request.js";
import { receipt as RECEIPT, library as LIB, tombstone as TOMB, selfLock as SELF, change as CHANGE, seqSig as SEQ, headerHash, libraryRoot } from "./signed.js";
import { initialState, apply as applyChange, changeHash, startHash, canOpen } from "./state.js";
import { te, b64, unb64, sha256, canon, readU64be, parseStrict, concat, equal, hkdf, gcmSeal, gcmOpen, randomBytes } from "./util.js";
import { kem } from "./pq.js";
import { verifyDeviceCert } from "./keys.js";
import { resourceChange as RCHANGE, resourceSeq as RSEQ } from "./signed.js";
import { resStartHash, resourceAt, resChangeHash, initialResource, applyResource } from "./resources.js";
import { newItemKey, sealName, openName, wrapItemKey, unwrapItemKey } from "./resource-crypto.js";
import { readObject, linkKeys, newLinkId, newLinkSecret, sealLinkPackage, LINK_MAX_MS } from "./links.js";
import { linkStatement as LINKST, dropRequest as DROPREQ, comment as COMMENT } from "./signed.js";
import { commentKey, sealComment, openComment, newCommentId, COMMENT_ID_RE } from "./comments.js";

// keyOf(tipId, at) returns the TIP-ID's identity public key that was valid at time `at` (from a
// TIP read replica). Every file a client opens is checked against its creator's signed receipt
// through the creator's device certificate, so keyOf is required to open files.
// marks: where settleScope keeps each shared folder's watermark ({ get(key), set(key, value) },
// either may be async); in memory when left out. See settleMarks for one kept in localStorage.
export function createClient({ tipId, deviceSk, cert, fetchImpl = globalThis.fetch.bind(globalThis), service = false, timeoutMs = 0, keyOf = null, marks = null }) {
  const markStore = marks ?? (() => { const m = new Map(); return { get: (k) => m.get(k), set: (k, v) => { m.set(k, v); } }; })();
  async function call(place, method, path, body, { raw = false, okStatuses = [200, 201] } = {}) {
    const bytes = body == null ? null : body instanceof Uint8Array ? body : te.encode(JSON.stringify(body));
    // aud names the service (the place id, "audit" or "keylog"), so a request cannot be replayed elsewhere.
    const h = await signRequest({ method, path, body: bytes ?? new Uint8Array(0), deviceSk, cert: service ? { service: true } : cert, aud: place.aud ?? place.id ?? "" });
    if (service) { h["x-tip-vault-service"] = "audit"; delete h["x-tip-vault-cert"]; }
    if (bytes && !(body instanceof Uint8Array)) h["content-type"] = "application/json";
    const r = await fetchImpl(place.url + path, { method, headers: h, body: bytes, ...(timeoutMs ? { signal: AbortSignal.timeout(timeoutMs) } : {}) });
    if (!okStatuses.includes(r.status)) { let msg = r.statusText; try { msg = (await r.json()).error ?? msg; } catch {} throw Object.assign(new Error(msg), { status: r.status }); }
    return raw ? new Uint8Array(await r.arrayBuffer()) : parseStrict(await r.text());
  }

  // Upload one file to one place (the primary). readData(start, end) returns bytes of the
  // plaintext; it is called segment by segment so a 25 GB file never sits in memory.
  // allowance: the account's signed allowance statement from the audit service
  // (GET /v1/coord/allowance), which the place checks before it takes the file (SPEC section 16).
  // getTicket(objectId): the audit service's upload ticket for this file at this place
  // (POST /v1/coord/ticket, SPEC section 16a), needed where places require one. It may also
  // return { ticket, allowance } (uploadTicket's answer): an editor adding to someone's shared
  // folder then uploads against the folder owner's allowance, which the ticket names as payer.
  async function upload({ place, slot = 0, length, readData, recipients, meta, thumb, onProgress, places = [], allowance = null, getTicket = null, now = Date.now() }) {
    const { header, ctx, plan: p } = await F.createFile(length, recipients, { owner: tipId });
    try {
      const id = await F.objectId(header);
      const sealer = await F.placeSealer(await F.placeKeyRaw(ctx, slot));
      const record = await F.sealRecord(ctx, meta ?? {});
      const got = getTicket ? await getTicket(id) : null;
      const ticket = got?.ticket ?? got, al = got?.ticket ? (got.allowance ?? null) : allowance;
      await call(place, "POST", "/v1/vault/objects", { object_id: id, header, record, slot, n: p.n, stored_len: p.storedLen, places, ...(al ? { allowance: al } : {}), ...(ticket ? { ticket } : {}) });
      // One pass: lock, seal for this place, hash, send, drop. Memory stays at one segment
      // plus 32 bytes per 64 KiB, so a 25 GB file never sits in memory.
      const unsealedLeaves = createLeafBuilder(), storedLeaves = createLeafBuilder(), table = new Uint8Array(32 * p.n);
      for (let i = 0; i < p.n; i++) {
        const ct = await F.sealSegment(ctx, i, p.n, await F.bodySegment(p, i, length, readData));
        await unsealedLeaves.push(ct); table.set(await segmentHash(i, ct), 32 * i);
        const stored = await sealer(i, ct); await storedLeaves.push(stored);
        await call(place, "PUT", `/v1/vault/objects/${id}/segments/${i}`, stored);
        onProgress?.({ phase: "send", done: i + 1, total: p.n });
      }
      const unsealedRoot = await rootOf(await levelsFromLeaves(await unsealedLeaves.finish()));
      const placeRoot = await rootOf(await levelsFromLeaves(await storedLeaves.finish()));
      await call(place, "PUT", `/v1/vault/objects/${id}/table`, table);
      let thumbHash = null;
      if (thumb) { const blob = await F.sealThumb(ctx, thumb); thumbHash = b64(await sha256(blob)); await call(place, "PUT", `/v1/vault/objects/${id}/thumb`, blob); }
      // Receipt v2 binds the segment table and the thumbnail too (review A, CR-A-1; review B, CR-B-3).
      const receipt = RECEIPT.sign({ t: "tip-vault-receipt", v: 2, object_id: id, owner: tipId, core_hash: b64(await F.coreHash(header)), suite: header.suite, stored_len: p.storedLen, n: p.n, unsealed_root: b64(unsealedRoot), seg_table: await segmentTableHash(p.n, table), record_hash: b64(await sha256(canon(record))), thumb_hash: thumbHash, header_hash: await headerHash(header), plain_len: length, created_at: now }, deviceSk);
      await call(place, "POST", `/v1/vault/objects/${id}/complete`, { receipt, place_root: b64(placeRoot) });
      // Seal keys for the audit service, so it can copy and audit without the file key.
      const sealKeys = {}; for (let s = 0; s < 8; s++) sealKeys[s] = b64(await F.placeKeyRaw(ctx, s));
      return { object_id: id, header, receipt, record, n: p.n, stored_len: p.storedLen, unsealed_root: b64(unsealedRoot), sealKeys };
    } finally { F.wipeContext(ctx); }
  }

  async function meta(place, id) { return call(place, "GET", `/v1/vault/objects/${id}`); }

  // Download and open from one place. Works from any single place on its own.
  // identity may be one identity or a list (own lock first, then share lock). A co-owner or a
  // person a file is shared with may hold their own lock, kept beside the file (never in the
  // shared header, which changes only through the file's history).
  const ownLocks = (mt) => (mt.self_lock?.lock?.body?.to_tip_id === tipId ? [mt.self_lock.lock.body.stanza] : []);
  const pick = (mt, identity) => {
    const list = Array.isArray(identity) ? identity : [identity]; const extra = ownLocks(mt);
    return list.find((x) => extra.some((s) => s.kid === x.kid)) ?? list.find((x) => mt.header.stanzas.some((s) => s.kid === x.kid)) ?? list[0];
  };
  // A place must serve the file it was asked for: the header must give this object id, and the
  // header, record and sizes must be the ones in the creator's signed receipt. Otherwise a place
  // could serve a file it made itself under someone else's id (security review round 3, finding
  // 4). The receipt's signature is checked through the creator's device certificate for every
  // file, the person's own included (review A, CR-A-1).
  async function checkMeta(mt, id) {
    if (!mt || mt.object_id !== id || (await F.objectId(mt.header)) !== id) throw new Error("This copy is not the file it claims to be.");
    const rc = mt.receipt?.body; const stride = mt.header.seg + F.TAG;
    if (!rc || rc.v !== 2 || rc.object_id !== id || rc.owner !== mt.owner || mt.header.owner !== mt.owner || rc.suite !== mt.header.suite || rc.core_hash !== b64(await F.coreHash(mt.header)) || rc.record_hash !== b64(await sha256(canon(mt.record)))
      || rc.n !== mt.n || rc.stored_len !== mt.stored_len || !Number.isSafeInteger(rc.n) || rc.n < 1 || !Number.isSafeInteger(rc.stored_len) || rc.stored_len - stride * (rc.n - 1) < F.TAG + 1 || rc.stored_len > stride * rc.n) throw new Error("This copy does not match its creator's receipt.");
    if (typeof keyOf !== "function") throw new Error("Cannot check the creator's receipt: no TIP-ID key lookup was given.");
    let pub; try { pub = await keyOf(mt.owner, rc.created_at); } catch { throw new Error("The creator's TIP-ID key could not be looked up, so the receipt cannot be checked."); }
    const cv = await verifyDeviceCert(mt.owner_cert, pub, rc.created_at);
    if (!cv.ok || cv.tipId !== mt.owner || !RECEIPT.verify(mt.receipt, cv.devicePub)) throw new Error("The creator's receipt signature does not verify.");
  }
  // The thumbnail, checked against the receipt before it is opened. None if the receipt has none.
  async function thumbOf(place, id, mt, ctx) {
    if (!mt.has_thumb || !mt.receipt.body.thumb_hash) return null;
    const blob = await call(place, "GET", `/v1/vault/objects/${id}/thumb`, null, { raw: true });
    if (b64(await sha256(blob)) !== mt.receipt.body.thumb_hash) throw new Error("The thumbnail does not match its creator's receipt.");
    return F.openThumb(ctx, blob);
  }
  const openMeta = async (mt, identity, id) => { await checkMeta(mt, id); return F.openHeader(mt.header, pick(mt, identity), { extra: ownLocks(mt) }); };

  // sink(bytes) receives the file in order, so a large file can go straight to disk. Without
  // a sink the file is gathered into one buffer of its exact length.
  // Every segment is checked against the creator's signed segment table before it is opened or
  // released, so a holder of the file key who controls a place cannot pass off other bytes, and
  // a sink never receives an unchecked byte (spec section 7a). At the end the root over all the
  // unsealed segments must equal the receipt's unsealed_root.
  // thumb: false skips the thumbnail (no request for it; thumb comes back null), as an export does.
  async function download({ place, id, identity, onProgress, sink, thumb: withThumb = true }) {
    const mt = await meta(place, id);
    const ctx = await openMeta(mt, identity, id);
    try {
      const r = await readObject({ get: (path, raw) => call(place, "GET", path, null, { raw }), id, mt, ctx, onProgress, sink });
      const record = await F.openRecord(ctx, mt.record);
      const thumb = withThumb ? await thumbOf(place, id, mt, ctx) : null;
      return { data: r.data, length: r.length, record, thumb, meta: mt };
    } finally { F.wipeContext(ctx); }
  }

  async function thumb(place, id, identity) {
    const mt = await meta(place, id); if (!mt.has_thumb) return null;
    const ctx = await openMeta(mt, identity, id);
    try { return await thumbOf(place, id, mt, ctx); } finally { F.wipeContext(ctx); }
  }

  async function record(place, id, identity) {
    const mt = await meta(place, id); const ctx = await openMeta(mt, identity, id);
    try { return { record: await F.openRecord(ctx, mt.record), meta: mt }; } finally { F.wipeContext(ctx); }
  }

  // ---------- the file's history. An owner signs one change; the audit service (coord) puts it
  // in order and sends it to every copy. Rules are in state.js.
  async function status(coord, id) { return call(coord, "GET", `/v1/coord/objects/${id}`); }
  // `as`: an organization that owns the file, when this person acts as an editor of its team.
  async function propose({ coord, id, ops, header, retries = 1, as = null }) {
    for (let attempt = 0; ; attempt++) {
      const st = await status(coord, id);
      const change = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: id, seq: st.seq + 1, prev: st.head, by: tipId, ...(as ? { as } : {}), at: Date.now(), ops: typeof ops === "function" ? await ops(st) : ops }, deviceSk);
      try { return await call(coord, "POST", `/v1/coord/objects/${id}/changes`, { change, ...(header ? { header: typeof header === "function" ? await header(st) : header } : {}) }); }
      catch (e) { if (e.status !== 409 || attempt >= retries) throw e; }
    }
  }
  // A header change made with the file key, which this person opens with their own lock.
  async function withKey(place, id, identity, fn) {
    const mt = await meta(place, id); const ctx = await openMeta(mt, identity, id);
    try { return await fn(ctx, mt); } finally { F.wipeContext(ctx); }
  }
  const lockOf = (st, tip) => Object.entries(st.file?.kids ?? {}).filter(([, t]) => t === tip).map(([k]) => k);
  // Every header an owner rewrites also drops the locks of people who left (they are marked
  // departed and can no longer open the file), so departed locks never pile up (review
  // 2026-12-17, finding 5). A lock being added now is kept. Null when nothing changes.
  async function newHeader(ctx, mt, { add = [], removeKids = [] }) {
    const keep = new Set(add.map((r) => r.kid));
    const dep = (mt?.file?.departed ?? []).filter((k) => !keep.has(k));
    const drop = [...new Set([...removeKids, ...dep])].filter((k) => ctx.header.stanzas.some((x) => x.kid === k));
    const adds = add.filter((r) => !ctx.header.stanzas.some((x) => x.kid === r.kid));
    if (!drop.length && !adds.length) return null;
    return F.rewriteStanzas(ctx, { add: adds, removeKids: drop });
  }
  const withHeader = async (ops, h) => (h ? { ops: [...ops, { op: "header", header_hash: await headerHash(h) }], header: h } : { ops });

  // Share with another TIP-ID: one new lock in the header plus a "share" change, together.
  async function share({ coord, places, id, identity, recipientTipId, recipientKemPub, as = null }) {
    return withKey(places[0], id, identity, async (ctx, mt) => {
      const r = await F.kemRecipient(recipientKemPub);
      // Their lock may still be in the header from before they left: then it only needs naming.
      const x = await withHeader([{ op: "share", to: recipientTipId, kid: r.kid }], await newHeader(ctx, mt, { add: [r] }));
      return propose({ coord, id, as, ...x, retries: 0 });
    });
  }
  // A lock of their own for a current editor of an organization that owns the file.
  async function teamLock({ coord, places, id, identity, org, editorTipId, editorKemPub, as = null }) {
    return withKey(places[0], id, identity, async (ctx, mt) => {
      const r = await F.kemRecipient(editorKemPub);
      const x = await withHeader([{ op: "team-lock", org, to: editorTipId, kid: r.kid }], await newHeader(ctx, mt, { add: [r] }));
      return propose({ coord, id, as, ...x, retries: 0 });
    });
  }
  async function teamUnlock({ coord, places, id, identity, editorTipId, as = null }) { return removePerson({ coord, places, id, identity, tip: editorTipId, op: "team-unlock", as }); }
  // Add an owner (a person's or an organization's TIP-ID). They open with their own vault.
  async function addOwner({ coord, places, id, identity, ownerTipId, kind = "person", ownerKemPub, as = null }) {
    return withKey(places[0], id, identity, async (ctx, mt) => {
      const r = await F.kemRecipient(ownerKemPub);
      const x = await withHeader([{ op: "add-owner", to: ownerTipId, kind, kid: r.kid }], await newHeader(ctx, mt, { add: [r] }));
      return propose({ coord, id, as, ...x, retries: 0 });
    });
  }
  // Remove a reader or an owner: the change, and their locks out of the header, together.
  // Copies they already saved stay theirs.
  async function unshare({ coord, places, id, identity, recipientTipId, as = null }) { return removePerson({ coord, places, id, identity, tip: recipientTipId, op: "unshare", as }); }
  async function removeOwner({ coord, places, id, identity, ownerTipId, as = null }) { return removePerson({ coord, places, id, identity, tip: ownerTipId, op: "remove-owner", as }); }
  async function removePerson({ coord, places, id, identity, tip, op, as = null }) {
    const st = await status(coord, id);
    // An organization that leaves takes its editors' team locks with it.
    const gone_people = [tip, ...(op === "remove-owner" ? (st.file?.editors ?? []).filter((e) => e.org === tip).map((e) => e.tip_id) : [])];
    const kids = gone_people.flatMap((t) => lockOf(st, t));
    return withKey(places[0], id, identity, async (ctx, mt) => {
      const x = await withHeader([{ op, to: tip }], await newHeader(ctx, mt, { removeKids: kids }));
      return propose({ coord, id, as, ...x, retries: 0 });
    });
  }
  // Take this TIP-ID off a file someone shared with it, so it leaves its Shared with me list
  // everywhere. No header change: only owners rewrite headers. The file's place in its history
  // comes from the places (only owners may read it from the coordinator): the furthest one, and
  // again if the coordinator says the file moved on meanwhile.
  async function leave({ coord, places, id }) {
    for (let attempt = 0; ; attempt++) {
      const metas = (await Promise.allSettled(places.map((p) => meta(p, id)))).filter((r) => r.status === "fulfilled").map((r) => r.value);
      if (!metas.length) throw Object.assign(new Error("No place answered for this file. Try again in a minute."), { status: 503 });
      const mt = metas.reduce((a, m) => (m.seq > a.seq ? m : a));
      const change = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: id, seq: mt.seq + 1, prev: mt.head, by: tipId, at: Date.now(), ops: [{ op: "unshare", to: tipId }] }, deviceSk);
      try { return await call(coord, "POST", `/v1/coord/objects/${id}/changes`, { change }); }
      catch (e) { if (e.status !== 409 || attempt >= 3) throw e; await new Promise((r) => setTimeout(r, 1500 * (attempt + 1))); }
    }
  }
  // Deletion. The creator alone may delete; any other owner asks, and a second owner who did
  // not bring them in (and was not brought in by them) approves. Any owner may cancel.
  const requestDelete = ({ coord, id, as = null }) => propose({ coord, id, as, ops: [{ op: "delete-request" }] });
  const approveDelete = ({ coord, id, requestSeq, as = null }) => propose({ coord, id, as, ops: [{ op: "delete-approve", request_seq: requestSeq }], retries: 0 });
  const cancelDelete = ({ coord, id, as = null }) => propose({ coord, id, as, ops: [{ op: "delete-cancel" }], retries: 0 });
  // Trash (SPEC section 13a). The creator moves a file to Trash; any other owner asks, and a
  // second owner approves with approveDelete. Restore: the creator directly, or one owner asks
  // and a second approves. Deleting for good is requestDelete signed under an erase
  // certificate (a client made with the short certificate from a fresh check).
  const trash = ({ coord, id, as = null }) => propose({ coord, id, as, ops: [{ op: "trash" }], retries: 0 });
  const askTrash = ({ coord, id, as = null }) => propose({ coord, id, as, ops: [{ op: "delete-request", trash: true }], retries: 0 });
  const restore = ({ coord, id, requestSeq = null, as = null }) => propose({ coord, id, as, ops: [{ op: "restore", ...(requestSeq != null ? { request_seq: requestSeq } : {}) }], retries: 0 });
  const askRestore = ({ coord, id, as = null }) => propose({ coord, id, as, ops: [{ op: "restore-request" }], retries: 0 });
  const cancelRestore = ({ coord, id, as = null }) => propose({ coord, id, as, ops: [{ op: "restore-cancel" }], retries: 0 });
  // ---------- folders and logical files (SPEC section 18). ownerKey: the vault's owner key (the
  // symmetric key this person's own locks use); item keys are wrapped under it, names sealed.
  const newResId = () => b64(F.randomId16());
  const resStatus = (coord, kind, id, { history = false, after = 0 } = {}) => call(coord, "GET", `/v2/coord/resources/${kind}/${id}${history ? `?history=1&after=${after}` : ""}`);
  async function resPropose({ coord, kind, id, ops, fresh = false, retries = 2 }) {
    for (let attempt = 0; ; attempt++) {
      const cur = fresh ? { seq: 0, head: await resStartHash(kind, id) } : await resStatus(coord, kind, id);
      // An ops function may return null: nothing to do any more (another device did it).
      const list = typeof ops === "function" ? await ops(cur) : ops;
      if (list == null) return { ...cur, skipped: true };
      const change = RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind, id, seq: cur.seq + 1, prev: cur.head, by: tipId, at: Date.now(), ops: list }, deviceSk);
      try { return await call(coord, "POST", `/v2/coord/resources/${kind}/${id}/changes`, { change }); }
      catch (e) { if (e.status !== 409 || fresh || attempt >= retries) throw e; }
    }
  }
  // ring (from scopeRing): the shared folder the item goes into. The item's key is then also
  // wrapped under the folder's newest key in the same change, so its people open it at once; an
  // editor adding to someone's shared folder must pass it. If the folder got a new key meanwhile
  // (409) or is waiting for one (423), a ring made with `coord` is refreshed and the add tried
  // again, a few times; if it still fails the error carries `object_id` (the stored file that has
  // no entry yet) and `code` ("rotation_pending" or "conflict"), so the page can retry or remove it.
  async function createItem({ coord, ownerKey, kind, parent = null, name, objectId = null, ring = null, tries = 4 }) {
    const id = newResId(), key = newItemKey();
    try {
      if (kind === "file" && objectId && ring) await ensurePayer(coord, objectId);
      for (let attempt = 1; ; attempt++) {
        const op = { op: "create", parent, name: await sealName(key, kind, id, { name }), key: await wrapItemKey(ownerKey, kind, id, key), ...(kind === "file" ? { object_id: objectId } : {}) };
        if (ring) sealable(ring);
        const ops = ring ? [op, { op: "scope-wrap", skey: await skeyFor(ring.key, ring.root, ring.epoch, kind, id, key) }] : [op];
        try { return await resPropose({ coord, kind, id, ops, fresh: true }); }
        catch (e) {
          if (![409, 423].includes(e.status) || !ring?.refresh || attempt >= tries) throw Object.assign(e, { object_id: objectId, code: e.status === 423 ? "rotation_pending" : e.status === 409 ? "conflict" : e.code });
          if (e.status === 423) await new Promise((r) => setTimeout(r, 750 * attempt));
          ring = await ring.refresh();
        }
      }
    } finally { key.fill(0); }
  }
  const createFolder = ({ coord, ownerKey, parent = null, name, ring = null }) => createItem({ coord, ownerKey, kind: "folder", parent, name, ring });
  const createFileEntry = ({ coord, ownerKey, parent = null, name, objectId, ring = null }) => createItem({ coord, ownerKey, kind: "file", parent, name, objectId, ring });
  const skeyLabel = (sk, kind, id) => te.encode(`tip-vault scope item key v1|${sk.root}|${sk.epoch}|${kind}|${id}`);
  // An item's key: under this person's owner key when they made it, else through the shared
  // folder's key ring (the folder's owner opening what an editor added, or a member).
  async function itemKeyOf({ ownerKey = null, ring = null, item }) {
    if (item.key && ownerKey) { try { return await unwrapItemKey(ownerKey, item.kind, item.id, item.key); } catch (e) { if (!ring) throw e; } }
    if (!ring || !item.skey) throw new Error("This item cannot be opened here.");
    const sk = item.skey; if (sk.root !== ring.root) throw new Error("This item is wrapped for another shared folder.");
    const K = await ring.keyFor(sk.epoch);
    return gcmOpen(K, unb64(sk.iv), unb64(sk.ct), skeyLabel(sk, item.kind, item.id));
  }
  async function itemName({ ownerKey = null, item, ring = null }) {
    const key = await itemKeyOf({ ownerKey, ring, item });
    try { return (await openName(key, item.kind, item.id, item.name)).name; } finally { key.fill(0); }
  }
  // A ring opened from an unbound key of an earlier release can open what is there, never seal.
  const sealable = (ring) => { if (ring.sealable === false) throw Object.assign(new Error("This shared folder needs a new key first. Opening the vault (settleScope) makes it."), { code: "rotation_needed" }); };
  // In a shared folder (ring given) a name is sealed under a new item key when the item's folder
  // wrap is for another folder or older than the folder's newest key, so someone who left never
  // reads the new name. Only the item's creator or the folder's owner gives a new key; an
  // editor renaming someone else's such item is refused (code "rekey_needed").
  async function renameItem({ coord, ownerKey = null, item, name, ring = null }) {
    const key = await itemKeyOf({ ownerKey, ring, item });
    let fresh = null;
    try {
      if (ring && (!item.skey || item.skey.root !== ring.root || item.skey.epoch < ring.epoch)) {
        sealable(ring);
        if (item.creator !== tipId && (item.space ?? item.creator) !== tipId) throw Object.assign(new Error("This item's name needs a new key first: its creator or the folder's owner renames it."), { code: "rekey_needed" });
        fresh = newItemKey();
        const rekey = { skey: await skeyFor(ring.key, ring.root, ring.epoch, item.kind, item.id, fresh), key: item.creator === tipId && ownerKey ? await wrapItemKey(ownerKey, item.kind, item.id, fresh) : null };
        return await resPropose({ coord, kind: item.kind, id: item.id, ops: [{ op: "rename", name: await sealName(fresh, item.kind, item.id, { name }), ...rekey }] });
      }
      return await resPropose({ coord, kind: item.kind, id: item.id, ops: [{ op: "rename", name: await sealName(key, item.kind, item.id, { name }) }] });
    } finally { key.fill(0); fresh?.fill(0); }
  }
  const moveItem = ({ coord, kind, id, parent = null }) => resPropose({ coord, kind, id, ops: [{ op: "move", parent }] });
  const addVersion = async ({ coord, id, objectId }) => { await ensurePayer(coord, objectId); return resPropose({ coord, kind: "file", id, ops: [{ op: "version-add", object_id: objectId }] }); };
  const selectVersion = ({ coord, id, objectId }) => resPropose({ coord, kind: "file", id, ops: [{ op: "version-select", object_id: objectId }] });
  const trashItem = ({ coord, kind, id }) => resPropose({ coord, kind, id, ops: [{ op: "trash" }] });
  const restoreItem = ({ coord, kind, id }) => resPropose({ coord, kind, id, ops: [{ op: "restore" }] });
  async function children({ coord, parent = null }) {
    const out = []; let after = null;
    for (;;) {
      const q = new URLSearchParams(); if (parent) q.set("parent", parent); if (after) q.set("after", after);
      const qs = q.toString(); const r = await call(coord, "GET", "/v2/coord/children" + (qs ? "?" + qs : ""));
      out.push(...r.items); if (!r.next || r.items.length < 200) return out; after = r.next;
    }
  }
  const spaceChanges = ({ coord, after = 0 }) => call(coord, "GET", `/v2/coord/space/changes?after=${after}`);
  // An item's signed history. With audit (the audit service's key ring) every change is checked
  // here: signed by a device of its author (through keyOf), numbered and countersigned by the
  // audit service, each one following the last. A history that does not check out is refused.
  async function itemHistory({ coord, kind, id, audit = null }) {
    const log = []; let after = 0;
    for (;;) {
      const r = await resStatus(coord, kind, id, { history: true, after }); log.push(...r.history);
      if (r.history.length < 200) { if (audit) await checkHistory(kind, id, r, log, audit); return { item: r, log }; }
      after = log[log.length - 1].change.body.seq;
    }
  }
  async function checkHistory(kind, id, item, log, audit) {
    if (!keyOf) throw new Error("Cannot check this history here.");
    const ring = asRing("audit", audit);
    let prev = await resStartHash(kind, id);
    for (const [i, e] of log.entries()) {
      const b = e.change?.body;
      if (!b || b.kind !== kind || b.id !== id || b.seq !== i + 1 || b.prev !== prev) throw new Error("This item's history does not check out.");
      const v = await verifyDeviceCert(e.cert, await keyOf(b.by, b.at), b.at);
      if (!v.ok || v.tipId !== b.by || !RCHANGE.verify(e.change, v.devicePub)) throw new Error("This item's history does not check out.");
      const h = await resChangeHash(e.change);
      const sb = e.seq?.body;
      if (!sb || sb.kind !== kind || sb.id !== id || sb.seq !== b.seq || sb.change_hash !== h || !ring.verifyAt(sb.at, (pub) => RSEQ.verify(e.seq, pub))) throw new Error("This item's history does not check out.");
      prev = h;
    }
    if (item.seq !== log.length || item.head !== prev) throw new Error("This item's history does not check out.");
  }
  // Point-in-time restore of a folder and every folder inside it: which files would go back to
  // the version they had at that moment. Worked out here from each file's signed history;
  // nothing changes until applyRestorePlan. Files added after the moment, and anything in Trash,
  // are left as they are. isLive(objectId), when given, skips a version that is no longer kept.
  // signerOk for a shared folder: who was an accepted editor at a moment, from its history.
  async function editorsOf(coord, root, audit, cache) {
    if (cache.has(root)) return cache.get(root);
    const { item, log } = await itemHistory({ coord, kind: "folder", id: root, audit });
    let st = await initialResource("folder", root, item.creator); const snaps = [];
    for (const e of log) { st = await applyResource(st, e.change, { rights: "replay" }); snaps.push({ at: e.change.body.at, members: st.scope?.members ?? {} }); }
    const fn = (tip, t) => { let m = null; for (const x of snaps) { if (x.at > t) break; m = x.members; } const r = m?.[tip]; return !!r && r.role === "editor" && r.status === "accepted"; };
    cache.set(root, fn); return fn;
  }
  async function restorePlan({ coord, parent = null, at, audit = null, isLive = null }) {
    const plan = []; const folders = [parent]; let seen = 0; const rosters = new Map();
    while (folders.length) {
      const f = folders.shift();
      for (const it of await children({ coord, parent: f })) {
        if (++seen > 100000) throw new Error("This folder holds too much to restore at once. Restore a folder inside it.");
        if (it.trash) continue;
        if (it.kind === "folder") { folders.push(it.id); continue; }
        if (it.created_at > at) continue;
        const { item, log } = await itemHistory({ coord, kind: "file", id: it.id, audit });
        // Changes by anyone but the creator and the owner must come from an editor of the shared
        // folder at that time, read from that folder's own history.
        const space = item.space ?? item.creator;
        const signerOk = log.some((e) => ![item.creator, space].includes(e.change.body.by)) && it.scope_root ? await editorsOf(coord, it.scope_root, audit, rosters) : null;
        const then = await resourceAt("file", item.id, item.creator, log, at, { signerOk, space });
        if (then.current && then.current !== item.current && (!isLive || isLive(then.current))) plan.push({ id: item.id, from: item.current, to: then.current });
      }
    }
    return plan;
  }
  // ---------- shared folders (SPEC section 19). A shared folder has a random scope key. The
  // owner keeps it wrapped under their owner key; each member gets it in an X-Wing envelope to
  // their sharing key, bound to the folder, the member and the key's epoch. Every item inside
  // carries its own item key wrapped under the scope key (skey), so members open names; the
  // files themselves reach members through ordinary file shares.
  // The owner's wrap is bound to its epoch (v 2). An unbound wrap (v 1, earlier releases) is
  // taken only for epoch 1, or with legacy (to open what is there and make a bound key, never
  // to seal anything new), so an audit service cannot pass an old key off as a newer one.
  async function ownerWrapOpen(ownerKey, rootId, w, epoch, { legacy = false } = {}) {
    if (!w) throw new Error("This folder's key is waiting for its owner's device.");
    if (w.v === 2) return unwrapItemKey(ownerKey, "scope", `${rootId}#${epoch}`, w);
    if (epoch !== 1 && !legacy) throw Object.assign(new Error("This shared folder needs a new key first. Opening the vault (settleScope) makes it."), { code: "rotation_needed" });
    return unwrapItemKey(ownerKey, "scope", rootId, w);
  }
  // The owner's copy of a key an editor made (owner_env), opened with the owner's sharing key.
  const ownerEnvOpen = (sc, rootId, shareIdentity) => { if (!shareIdentity) throw new Error("This folder's new key opens with your sharing key."); return openScopeKey(sc.owner_env, shareIdentity.sk, rootId, tipId, sc.epoch); };
  const ownerKeyFrom = (sc, rootId, ownerKey, shareIdentity, opts) => (sc.owner_env && !sc.owner_wrap ? ownerEnvOpen(sc, rootId, shareIdentity) : ownerWrapOpen(ownerKey, rootId, sc.owner_wrap, sc.epoch, opts));
  // The folder's newest key, for its owner. A folder no longer shared opens its last key (past).
  const scopeKeyOf = ({ ownerKey, root, shareIdentity = null, legacy = false }) => {
    const sc = root.scope ?? root.past; if (!sc) return Promise.reject(new Error("This folder is not shared."));
    return ownerKeyFrom(sc, root.id, ownerKey, shareIdentity, { legacy });
  };
  // A member's key: their envelope must be for the folder's newest epoch.
  async function memberScopeKey({ shareIdentity, root }) {
    const m = root.scope?.members?.[tipId]; if (!m?.wrap) throw new Error("This folder was not shared with you.");
    if ((m.epoch ?? root.scope.epoch) !== root.scope.epoch) throw new Error("This folder's newest key has not reached you yet.");
    return openScopeKey(m.wrap, shareIdentity.sk, root.id, tipId, root.scope.epoch);
  }
  async function skeyFor(K, root, epoch, kind, id, itemKey) {
    const iv = randomBytes(12);
    return { v: 1, root, epoch, iv: b64(iv), ct: b64(await gcmSeal(K, iv, itemKey, te.encode(`tip-vault scope item key v1|${root}|${epoch}|${kind}|${id}`))) };
  }
  // The key chain: each older key sealed under the one after it.
  const chainLabel = (root, e) => te.encode(`tip-vault scope chain v1|${root}|${e}|${e + 1}`);
  async function sealChain(newer, older, root, e) { const iv = randomBytes(12); return { v: 1, iv: b64(iv), ct: b64(await gcmSeal(newer, iv, older, chainLabel(root, e))) }; }
  // A shared folder's keys for this device: the newest (from the owner's wrap, or the member's own
  // envelope) and every older one through the key chain. Returns { root, epoch, key, keyFor(e),
  // wipe(), sealable, refresh? }. key is the newest key. sealable is false for an owner's ring
  // opened from an unbound key above epoch 1: it opens, never seals, until settleScope gives the
  // folder a bound key. With coord, refresh() reads the folder again and returns a new ring.
  async function scopeRing({ ownerKey = null, shareIdentity = null, root, coord = null }) {
    const sc = root.scope ?? root.past ?? null; if (!sc) throw new Error("This folder is not shared.");
    const owner = (root.space ?? root.creator) === tipId;
    const epoch = sc.epoch;
    const legacy = owner && !sc.owner_env && sc.owner_wrap?.v !== 2 && epoch !== 1;
    const key = owner ? await ownerKeyFrom(sc, root.id, ownerKey, shareIdentity, { legacy }) : await memberScopeKey({ shareIdentity, root });
    const keys = new Map([[epoch, key]]); const chain = sc.chain ?? {};
    async function keyFor(e) {
      if (!Number.isSafeInteger(e) || e < 1 || e > epoch) throw new Error("This item was sealed for a key this folder does not have.");
      let x = epoch; while (!keys.has(e)) {
        const k = keys.get(x), c = chain[x - 1];
        if (!keys.has(x - 1)) { if (!c) throw new Error("An older key of this folder is not available."); keys.set(x - 1, await gcmOpen(k, unb64(c.iv), unb64(c.ct), chainLabel(root.id, x - 1))); }
        x -= 1;
      }
      return keys.get(e);
    }
    const ring = { root: root.id, epoch, key, keyFor, sealable: !legacy, wipe() { for (const k of keys.values()) k.fill(0); keys.clear(); } };
    if (coord) ring.refresh = async () => scopeRing({ ownerKey, shareIdentity, coord, root: await call(coord, "GET", `/v2/coord/resources/folder/${root.id}`) });
    return ring;
  }
  // An item's name, opened with the shared folder's key (scopeKey: the key of the item's own
  // epoch), or with a ring for an item wrapped under any of the folder's keys.
  async function scopedName({ scopeKey = null, item, ring = null }) {
    const sk = item.skey; if (!sk) throw new Error("This item is not ready yet.");
    if (ring && sk.root !== ring.root) throw new Error("This item is wrapped for another shared folder.");
    const K = ring ? await ring.keyFor(sk.epoch) : scopeKey;
    const key = await gcmOpen(K, unb64(sk.iv), unb64(sk.ct), skeyLabel(sk, item.kind, item.id));
    try { return (await openName(key, item.kind, item.id, item.name)).name; } finally { key.fill(0); }
  }
  // The last key a folder had before it stopped being shared: from `past`, or, for a folder
  // stopped by an earlier release, from its own signed history (checked with audit when given).
  async function lastKeyOf({ coord, ownerKey, folder, shareIdentity, audit }) {
    if (folder.past) return { epoch: folder.past.epoch, key: await ownerKeyFrom(folder.past, folder.id, ownerKey, shareIdentity, { legacy: true }) };
    if (!folder.last_epoch) return null;
    try {
      const { item, log } = await itemHistory({ coord, kind: "folder", id: folder.id, audit });
      let st = await initialResource("folder", folder.id, item.creator), last = null;
      for (const e of log) { if (e.change.body.ops.some((x) => x?.op === "share-close") && st.scope) last = st.scope; st = await applyResource(st, e.change, { rights: "replay" }); }
      if (!last || last.epoch !== folder.last_epoch) return null;
      return { epoch: last.epoch, key: await ownerKeyFrom(last, folder.id, ownerKey, shareIdentity, { legacy: true }) };
    } catch { return null; }
  }
  // Share a folder: a new key bound to its epoch. Shared before, its last key goes into the new
  // chain (prev), so everything wrapped before still opens.
  async function shareFolder({ coord, ownerKey, folder, shareIdentity = null, audit = null }) {
    const K = newItemKey(); const ik = await unwrapItemKey(ownerKey, "folder", folder.id, folder.key);
    const old = await lastKeyOf({ coord, ownerKey, folder, shareIdentity, audit });
    try {
      return await resPropose({ coord, kind: "folder", id: folder.id, ops: async (cur) => {
        const epoch = (cur.last_epoch ?? 0) + 1;
        const owner_wrap = { ...(await wrapItemKey(ownerKey, "scope", `${folder.id}#${epoch}`, K)), v: 2 };
        const prev = old && old.epoch === epoch - 1 ? { prev: await sealChain(K, old.key, folder.id, epoch - 1) } : {};
        return [{ op: "share-open", owner_wrap, ...prev }, { op: "scope-wrap", skey: await skeyFor(K, folder.id, epoch, "folder", folder.id, ik) }];
      } });
    } finally { K.fill(0); ik.fill(0); old?.key.fill(0); }
  }
  // role: "viewer" (default) or "editor" (needs editors switched on at the audit service).
  // limitBytes: for an editor, the most of the owner's storage they may fill in this folder
  // (counted as places count, files and waiting uploads); null or left out: no limit.
  async function inviteMember({ coord, ownerKey, root, tipId: to, kemPub, role = "viewer", shareIdentity = null, limitBytes = null }) {
    const K = await scopeKeyOf({ ownerKey, root, shareIdentity });
    try { return await resPropose({ coord, kind: "folder", id: root.id, ops: [{ op: "member-invite", to, role, wrap: await sealScopeKey(kemPub, root.id, to, root.scope.epoch, K), ...(limitBytes != null ? { limit_bytes: limitBytes } : {}) }] }); } finally { K.fill(0); }
  }
  // limitBytes: a number sets the limit, null takes it away, left out keeps it.
  const setMemberRole = ({ coord, id, tipId: to, role, limitBytes = undefined }) => resPropose({ coord, kind: "folder", id, ops: [{ op: "member-role", to, role, ...(limitBytes !== undefined ? { limit_bytes: limitBytes } : {}) }] });
  // kemOf(tipId) returns a person's sharing key (X-Wing public key). It returns null (or throws
  // an error with status 404 or code "not_found") when the person has none; any other error is
  // treated as a passing failure and stops the new key.
  async function lookupKem(kemOf, t) {
    try { const k = await kemOf(t); return k ?? null; }
    catch (e) { if (e?.status === 404 || e?.code === "not_found") return null; throw e; }
  }
  // A new folder key for the owner and every remaining member, with the key before it in the
  // chain. Members whose sharing key cannot be found are dropped from the folder (drop). The
  // owner signs it with their own wrap; an editor signs it with the owner's copy in an envelope
  // to the owner's sharing key.
  async function rotateOp({ ownerKey = null, shareIdentity = null, cur, kemOf, without = null }) {
    const owner = (cur.space ?? cur.creator) === tipId;
    const old = owner ? await scopeKeyOf({ ownerKey, root: cur, shareIdentity, legacy: true }) : await memberScopeKey({ shareIdentity, root: cur });
    const K = newItemKey(); const e = cur.scope.epoch;
    try {
      const wraps = {}, drop = [];
      for (const t of Object.keys(cur.scope.members)) {
        if (t === without) continue;
        const pub = await lookupKem(kemOf, t);
        if (pub) wraps[t] = await sealScopeKey(pub, cur.id, t, e + 1, K); else drop.push(t);
      }
      let mine;
      if (owner) mine = { owner_wrap: { ...(await wrapItemKey(ownerKey, "scope", `${cur.id}#${e + 1}`, K)), v: 2 } };
      else { const pub = await lookupKem(kemOf, cur.space ?? cur.creator); if (!pub) throw new Error("The folder's owner has no sharing key, so a new key cannot be made for them."); mine = { owner_env: await sealScopeKey(pub, cur.id, cur.space ?? cur.creator, e + 1, K) }; }
      return { op: "scope-rotate", ...mine, chain: await sealChain(K, old, cur.id, e), wraps, ...(drop.length ? { drop } : {}) };
    } finally { K.fill(0); old.fill(0); }
  }
  // Make the new key a folder is waiting for. The owner (ownerKey) or an editor (shareIdentity).
  // Does nothing when no key is owed any more (another device made it): the result then carries
  // skipped: true. A folder with an unbound owner wrap above epoch 1 is given a bound key by its owner.
  const rotateScopeKey = ({ coord, ownerKey = null, shareIdentity = null, id, kemOf }) => resPropose({ coord, kind: "folder", id, ops: async (cur) => {
    const legacy = (cur.space ?? cur.creator) === tipId && cur.scope && cur.scope.epoch > 1 && !cur.scope.owner_env && cur.scope.owner_wrap?.v !== 2;
    return cur.scope?.rotation_pending || legacy ? [await rotateOp({ ownerKey, shareIdentity, cur, kemOf })] : null;
  } });
  // With ownerKey and kemOf, the folder gets a new key in the same change. Without them (as
  // earlier releases did), the folder is left waiting for one (rotation_pending): settleScope
  // makes it.
  const removeMember = ({ coord, id, tipId: to, ownerKey = null, kemOf = null, shareIdentity = null }) => resPropose({ coord, kind: "folder", id, ops: ownerKey && kemOf ? async (cur) => [{ op: "member-remove", to }, await rotateOp({ ownerKey, shareIdentity, cur, kemOf, without: to })] : [{ op: "member-remove", to }] });
  // Stop sharing. With places and identity, the owner's device first takes back every file of
  // the folder it is an owner of from every member and everyone who left (SPEC section 19);
  // the result then also carries { taken, failed }.
  async function stopSharing({ coord, id, places = null, identity = null }) {
    const out = { granted: [], taken: [], failed: [] };
    if (places && identity) {
      for (let after = 0; ;) {
        const page = await call(coord, "GET", `/v2/coord/scopes/${id}/owed?closing=1&after=${after}`);
        for (const entry of page.owed) await settleOwed({ coord, places, entry, identity, kemOf: null, out });
        if (page.done || page.next === after) break; after = page.next;
      }
    }
    const r = await resPropose({ coord, kind: "folder", id, ops: [{ op: "share-close" }] });
    return places && identity ? { ...r, taken: out.taken, failed: out.failed } : r;
  }
  const acceptFolder = ({ coord, id }) => resPropose({ coord, kind: "folder", id, ops: [{ op: "member-accept", future: true }] });
  const leaveFolder = ({ coord, id }) => resPropose({ coord, kind: "folder", id, ops: [{ op: "member-leave" }] });
  // Wrap an item's key under the shared folder's newest key, so members can open its name. The
  // item's key comes from this person's owner key, or (ring) through the folder; from (a ring
  // of another shared folder) opens an item moved in from there.
  async function scopeWrap({ coord, ownerKey = null, item, root, scopeKey = null, ring = null, from = null }) {
    if (ring) sealable(ring);
    const ik = await itemKeyOf({ ownerKey, ring: from ?? ring, item });
    try { return await resPropose({ coord, kind: item.kind, id: item.id, ops: [{ op: "scope-wrap", skey: await skeyFor(ring ? ring.key : scopeKey, root.id, ring ? ring.epoch : root.scope.epoch, item.kind, item.id, ik) }] }); } finally { ik.fill(0); }
  }
  // Every page of GET /v2/coord/scopes.
  async function scopePages(coord) {
    const scopes = [], owned = []; let after = "", ownedAfter = "", more = true, ownedMore = true;
    while (more || ownedMore) {
      const r = await call(coord, "GET", `/v2/coord/scopes?after=${encodeURIComponent(more ? after : "\uffff")}&owned_after=${encodeURIComponent(ownedMore ? ownedAfter : "\uffff")}`);
      if (more) { scopes.push(...(r.scopes ?? [])); more = !!r.next; after = r.next ?? ""; }
      if (ownedMore) { owned.push(...(r.owned ?? [])); ownedMore = !!r.owned_next; ownedAfter = r.owned_next ?? ""; }
    }
    return { scopes, owned };
  }
  const scopes = async ({ coord }) => (await scopePages(coord)).scopes;
  // { scopes, owned }: folders this person was invited to or belongs to (with role, epoch,
  // rotation_pending), and folders they share (with rotation_pending and key_waiting).
  const allScopes = ({ coord }) => scopePages(coord);
  async function scopeItems({ coord, id, max = 200000, after: from = 0 }) {
    const out = new Map(); let after = from;
    for (;;) {
      const r = await call(coord, "GET", `/v2/coord/scopes/${id}/items?after=${after}`);
      for (const x of r.items) out.set(x.item.id, x.item);
      if (r.items.length < 500 || r.next === after || out.size >= max) return [...out.values()];
      after = r.next;
    }
  }
  // File changes this device owes one file of a shared folder: its people who cannot open it
  // get it (the folder's owner as an owner of it, where owners are switched on), the people who
  // left lose it. One change per 7 people, with the header that adds or drops their locks. A
  // person whose sharing key cannot be found is reported in failed and tried again next time.
  async function settleOwed({ coord, places, entry, identity, kemOf, out }) {
    const st = await status(coord, entry.object_id);
    const steps = [];
    for (const g of entry.grant) {
      let pub = null; try { pub = kemOf ? await lookupKem(kemOf, g.to) : null; } catch (e) { out.failed.push({ object_id: entry.object_id, to: g.to, error: e.message }); continue; }
      if (!pub) { out.failed.push({ object_id: entry.object_id, to: g.to, error: kemOf ? "no sharing key was found for this person" : "no sharing key lookup was given" }); continue; }
      steps.push({ ...g, give: true, pub });
    }
    for (const t of entry.take) steps.push({ to: t, give: false });
    for (let i = 0; i < steps.length; i += 7) {
      const part = steps.slice(i, i + 7);
      try {
        const adds = [], ops = [], kids = [];
        for (const p of part) {
          if (p.give) { const r = await F.kemRecipient(p.pub); adds.push(r); ops.push(p.as === "owner" ? { op: "add-owner", to: p.to, kind: "person", kid: r.kid } : { op: "share", to: p.to, kid: r.kid }); }
          else { ops.push({ op: "unshare", to: p.to }); kids.push(...lockOf(st, p.to)); }
        }
        await withKeyAny(places, entry.object_id, identity, async (ctx, mt) => propose({ coord, id: entry.object_id, ...(await withHeader(ops, await newHeader(ctx, mt, { add: adds, removeKids: kids }))), retries: 0 }));
        for (const p of part) (p.give ? out.granted : out.taken).push({ object_id: entry.object_id, to: p.to, ...(p.give ? { as: p.as } : {}) });
      } catch (e) { for (const p of part) out.failed.push({ object_id: entry.object_id, to: p.to, error: e.message }); }
    }
  }
  // Settle one file just added to a shared folder (a new file or version): its people get it.
  async function settleFile({ coord, places, root, objectId, identity, kemOf }) {
    const out = { granted: [], taken: [], failed: [] };
    const r = await call(coord, "GET", `/v2/coord/scopes/${root}/owed?object=${encodeURIComponent(objectId)}`);
    for (const entry of r.owed) await settleOwed({ coord, places, entry, identity, kemOf, out });
    return out;
  }
  // A folder wrap that does not open with the ring (or names another folder) is wrapped again
  // where this device can: the owner for any item it can open (its own, or one moved in from
  // another of its shared folders), anyone for an item they created or one with no wrap.
  async function checkWrap({ coord, ownerKey, shareIdentity, it, root, ring, owner, rings, out }) {
    if (it.trash || (!owner && it.creator !== tipId)) return;
    if (it.skey && it.skey.root === ring.root) {
      try { const k = await itemKeyOf({ ring, item: it }); try { await openName(k, it.kind, it.id, it.name); return; } finally { k.fill(0); } } catch {}
    }
    if (!ring.sealable) return;
    let from = null;
    if (owner && it.skey && it.skey.root !== ring.root && it.key == null) {
      if (!rings.has(it.skey.root)) { try { rings.set(it.skey.root, await scopeRing({ ownerKey, shareIdentity, root: await call(coord, "GET", `/v2/coord/resources/folder/${it.skey.root}`) })); } catch { rings.set(it.skey.root, null); } }
      from = rings.get(it.skey.root);
    }
    // Broken for good (nobody this device can reach holds its key): reported, not retried.
    try { (await itemKeyOf({ ownerKey, ring: from ?? ring, item: it })).fill(0); } catch { out.broken.push({ item_id: it.id, error: "This item's folder wrap does not open, and this device cannot repair it." }); return; }
    try { await scopeWrap({ coord, ownerKey, item: it, root, ring, from }); out.wrapped++; if (it.skey) out.repaired.push(it.id); }
    catch (e) { out.failed.push({ item_id: it.id, error: e.message }); }
  }
  const DAY = 86400e3;
  const markKey = (root) => `${tipId}|${root}`;
  // Whatever this device owes one shared folder, done now; the page calls it on open for every
  // shared folder (settleAll). A folder waiting for a new key gets it (from its owner, or from an
  // editor while the owner is away); the owner takes in a key an editor made for them; items
  // whose folder wrap is missing or does not open are wrapped again where this device can; file
  // shares go to the folder's people for files this device's person is an owner of, and are
  // taken back from people who left. Only what changed since this device's last complete settle
  // is looked at (its watermark, kept in marks), unless the folder's people changed since or the
  // watermark is a day old; a settle with nothing to do costs one request.
  // root: the folder (as GET /v2/coord/resources/folder/{id} or allScopes gives it) or its id.
  async function settleScope({ coord, places, root, ownerKey = null, identity, shareIdentity = null, kemOf = null }) {
    const id = typeof root === "string" ? root : root.id;
    let requests = 0;
    let r = typeof root === "string" || !root.scope ? (requests++, await call(coord, "GET", `/v2/coord/resources/folder/${id}`)) : root;
    const out = { root: id, rotated: false, wrapped: 0, repaired: [], broken: [], granted: [], taken: [], failed: [], epoch: r.scope?.epoch ?? null, upto: null, requests: 0 };
    if (!r.scope) { out.requests = requests; return out; }
    const owner = (r.space ?? r.creator) === tipId;
    const role = r.scope.members?.[tipId];
    if (!owner && role?.status !== "accepted") { out.requests = requests; return out; }
    const legacy = owner && r.scope.epoch > 1 && !r.scope.owner_env && r.scope.owner_wrap?.v !== 2;
    if (r.scope.rotation_pending || legacy) {
      if (owner || role?.role === "editor") {
        if (!kemOf || (owner ? !ownerKey : !shareIdentity)) throw new Error("A new folder key needs the members' sharing keys.");
        const x = await rotateScopeKey({ coord, ownerKey, shareIdentity, id, kemOf }); requests += 2;
        if (!x.skipped) out.rotated = true;
        r = x.skipped ? (requests++, await call(coord, "GET", `/v2/coord/resources/folder/${id}`)) : x;
        out.epoch = r.scope.epoch;
      }
    }
    // A key an editor made for the owner, turned into the owner's own wrap.
    if (owner && r.scope.owner_env && ownerKey && shareIdentity) {
      const K = await ownerEnvOpen(r.scope, id, shareIdentity);
      try { r = await resPropose({ coord, kind: "folder", id, ops: async (cur) => (cur.scope?.owner_env ? [{ op: "owner-wrap", owner_wrap: { ...(await wrapItemKey(ownerKey, "scope", `${id}#${cur.scope.epoch}`, K)), v: 2 } }] : null) }); requests += 2; } finally { K.fill(0); }
      if (r.skipped) { r = await call(coord, "GET", `/v2/coord/resources/folder/${id}`); requests++; }
    }
    let ring = null;
    try { ring = await scopeRing({ ownerKey, shareIdentity, root: r }); } catch (e) { out.failed.push({ root: id, error: e.message }); }
    const mark = await markStore.get(markKey(id));
    const since = mark && Date.now() - mark.at < DAY ? mark.upto : null;
    const rings = new Map();
    try {
      for (let after = 0, first = true; ;) {
        const q = new URLSearchParams({ after: String(after) }); if (since != null) q.set("since", String(since));
        const page = await call(coord, "GET", `/v2/coord/scopes/${id}/owed?${q}`); requests++;
        if (first) { out.upto = page.upto; first = false; }
        if (ring) for (const x of page.items ?? []) await checkWrap({ coord, ownerKey, shareIdentity, it: x.item, root: r, ring, owner, rings, out });
        for (const entry of page.owed) await settleOwed({ coord, places, entry, identity, kemOf, out });
        if (page.done || page.next === after) break;
        after = page.next;
      }
    } finally { ring?.wipe(); for (const x of rings.values()) x?.wipe(); }
    // The watermark moves only when everything owed was done, so a failure is tried again.
    if (!out.failed.length && out.upto != null) await markStore.set(markKey(id), { upto: out.upto, at: Date.now() });
    out.requests = requests;
    return out;
  }
  // Every shared folder this person owns or belongs to. Never throws for one folder.
  async function settleAll({ coord, places, ownerKey = null, identity, shareIdentity = null, kemOf = null }) {
    const { scopes: mine, owned } = await allScopes({ coord });
    const roots = [...owned.map((x) => x.item ?? x.root), ...mine.filter((x) => x.status === "accepted").map((x) => x.item ?? x.root)];
    const results = [];
    for (const root of roots) { try { results.push(await settleScope({ coord, places, root, ownerKey, identity, shareIdentity, kemOf })); } catch (e) { results.push({ root: root.id ?? root, error: e.message }); } }
    return results;
  }
  async function applyRestorePlan({ coord, plan }) {
    const done = [];
    for (const p of plan) { try { await selectVersion({ coord, id: p.id, objectId: p.to }); done.push({ ...p, ok: true }); } catch (e) { done.push({ ...p, ok: false, error: e.message }); } }
    return done;
  }

  // ---------- share links (SPEC section 20). The creator's device opens the file, seals its key
  // with name, type and size under the link key, and signs the link's terms. Returns the link
  // id and the secret for the part of the URL after "#".
  async function createLink({ coord, places, id, identity, days = 30, maxDownloads = null, password = null }) {
    const linkId = newLinkId(), secret = newLinkSecret();
    const { key, check } = await linkKeys(secret, linkId, password);
    try {
      return await withKey(places[0], id, identity, async (ctx, mt) => {
        const rec = await F.openRecord(ctx, mt.record);
        const pkg = { v: 1, by: tipId, fk: b64(ctx.fk), name: String(rec.name ?? "file").slice(0, 300), mime: String(rec.mime ?? "application/octet-stream").slice(0, 200), size: Number(rec.size) || 0 };
        const at = Date.now();
        const statement = LINKST.sign({ t: "tip-vault-link", v: 1, op: "create", link_id: linkId, object_id: id, by: tipId, at, expires_at: at + Math.min(Math.max(1, days), 30) * 86400e3, max_downloads: maxDownloads, check, package: await sealLinkPackage(key, linkId, id, pkg) }, deviceSk);
        const r = await call(coord, "POST", "/v1/coord/links", { statement });
        return { ...r, link_id: linkId, secret: b64(secret) };
      });
    } finally { key.fill(0); secret.fill(0); }
  }
  async function revokeLink({ coord, linkId, objectId }) {
    const statement = LINKST.sign({ t: "tip-vault-link", v: 1, op: "revoke", link_id: linkId, object_id: objectId, by: tipId, at: Date.now() }, deviceSk);
    return call(coord, "POST", "/v1/coord/links", { statement });
  }
  // ---------- comments (SPEC section 23). The comment key comes from the file key, so only people
  // who can open the file read or write comments; each comment is signed by its author's device.
  // The file key from the first place that serves the file, then the next if one fails.
  async function withKeyAny(places, id, identity, fn) {
    let mt = null, ctx = null, last = null;
    for (const pl of places ?? []) { try { mt = await meta(pl, id); ctx = await openMeta(mt, identity, id); break; } catch (e) { last = e; } }
    if (!ctx) throw last ?? new Error("No place was given for this file.");
    try { return await fn(ctx, mt); } finally { F.wipeContext(ctx); }
  }
  async function addComment({ coord, places, id, identity, text, parent = null }) {
    return withKeyAny(places, id, identity, async (ctx) => {
      const key = await commentKey(ctx.fk, id);
      try {
        const fields = { object_id: id, comment_id: newCommentId(), by: tipId, at: Date.now(), parent: parent ?? null };
        const ct = await sealComment(key, fields, text);
        const statement = COMMENT.sign({ t: "tip-vault-comment", v: 1, op: "add", ...fields, ct }, deviceSk);
        return await call(coord, "POST", "/v1/coord/comments", { statement });
      } finally { key.fill(0); }
    });
  }
  async function removeComment({ coord, objectId, commentId }) {
    const statement = COMMENT.sign({ t: "tip-vault-comment", v: 1, op: "remove", comment_id: commentId, object_id: objectId, by: tipId, at: Date.now() }, deviceSk);
    return call(coord, "POST", "/v1/coord/comments", { statement });
  }
  // A file's comments, oldest first: the newest `limit` (before the cursor `before`, which is the
  // array's `before` from the previous call). The array carries `more` (earlier comments remain)
  // and `before`. A comment whose signature, author or sealed text does not check out comes back
  // with text null and verified false; this never throws for one.
  // Removed comments (tombstones) only with includeRemoved.
  async function comments({ coord, places, id, identity, limit = 200, before = null, includeRemoved = false }) {
    const q = new URLSearchParams({ limit: String(limit) }); if (before) q.set("before", before); if (includeRemoved) q.set("removed", "1");
    const r = await call(coord, "GET", `/v1/coord/comments/${encodeURIComponent(id)}?${q}`);
    const list = r.comments ?? [];
    const out = Object.assign([], { more: !!r.more, before: r.before ?? null });
    if (!list.length) return out;
    return withKeyAny(places, id, identity, async (ctx) => {
      const key = await commentKey(ctx.fk, id);
      const certs = new Map();
      try {
        for (const [i, c] of list.entries()) {
          // A long thread never holds the page for long.
          if (i && i % 25 === 0) await new Promise((res) => setTimeout(res, 0));
          const row = { comment_id: c.comment_id, by: c.by, at: c.at, parent: c.parent ?? null, text: null, removed: c.removed_at != null, verified: false };
          if (!row.removed) row.text = await checkComment(c, id, key, certs).catch(() => null);
          row.verified = row.text != null;
          out.push(row);
        }
        return out;
      } finally { key.fill(0); }
    });
  }
  // Live comment counts for files this person takes part in: { [object id]: n }.
  const commentCounts = async ({ coord, ids }) => (await call(coord, "POST", "/v1/coord/comments/counts", { object_ids: ids })).counts;
  // certs: device certificates already checked in this call, keyed by the certificate's hash and
  // the TIP-ID key valid at this comment's time, so a key change is checked as without the cache.
  async function checkComment(c, id, key, certs = new Map()) {
    const s = c.statement, b = s?.body;
    if (!b || b.t !== "tip-vault-comment" || b.v !== 1 || b.op !== "add" || b.object_id !== id || c.object_id !== id || b.comment_id !== c.comment_id || !COMMENT_ID_RE.test(b.comment_id) || b.by !== c.by || b.at !== c.at || (b.parent ?? null) !== (c.parent ?? null)) throw new Error("bad comment");
    if (typeof keyOf !== "function") throw new Error("no key lookup");
    const idKey = await keyOf(b.by, b.at);
    const h = b64(await sha256(canon(c.device_cert ?? null))) + "|" + b64(await sha256(idKey));
    let v = certs.get(h);
    // A certificate is checked once per key per call; each comment's time must still fall inside it.
    const nb = c.device_cert?.body?.not_before, na = c.device_cert?.body?.not_after;
    if (!v || !(b.at >= nb - 60000 && b.at <= na)) { v = await verifyDeviceCert(c.device_cert, idKey, b.at); if (v.ok) certs.set(h, v); }
    if (!v.ok || v.tipId !== b.by || !COMMENT.verify(s, v.devicePub)) throw new Error("bad signature");
    return openComment(key, { object_id: id, comment_id: b.comment_id, by: b.by, at: b.at, parent: b.parent ?? null }, b.ct);
  }
  // ---------- request links (SPEC section 22). sharePub: this person's sharing key (X-Wing),
  // which senders encrypt to; the request's terms are signed here so a sender's page can check
  // that key against this TIP-ID before it encrypts anything.
  async function createDropRequest({ coord, sharePub, days = 7, budgetBytes = 2 ** 30, maxFileBytes = null, maxFiles = 50, title = "", folderId = null }) {
    const request_id = b64(F.randomId16()), at = Date.now();
    const statement = DROPREQ.sign({ t: "tip-vault-drop-request", v: 1, op: "create", request_id, by: tipId, at, expires_at: at + Math.min(Math.max(1, days), 30) * 86400e3, budget_bytes: budgetBytes, max_file_bytes: maxFileBytes ?? Math.min(budgetBytes, 2 * 2 ** 30), max_files: maxFiles, title: String(title).slice(0, 120), folder_id: folderId, owner_kem: b64(sharePub) }, deviceSk);
    return call(coord, "POST", "/v1/coord/drop-requests", { statement });
  }
  async function revokeDropRequest({ coord, requestId }) {
    const statement = DROPREQ.sign({ t: "tip-vault-drop-request", v: 1, op: "revoke", request_id: requestId, by: tipId, at: Date.now() }, deviceSk);
    return call(coord, "POST", "/v1/coord/drop-requests", { statement });
  }
  const dropRequests = async ({ coord }) => (await call(coord, "GET", "/v1/coord/drop-requests")).requests;
  const waitingDrops = async ({ coord }) => (await call(coord, "GET", "/v1/coord/drops")).uploads;
  const settleDrop = ({ coord, objectId, op }) => call(coord, "POST", `/v1/coord/drops/${objectId}`, { op });
  // Open an upload waiting in quarantine with this person's sharing key: its name, type, size
  // and note, and the bytes, every segment checked against the table that came with it.
  async function openDrop({ place, id, shareIdentity, onProgress = null, sink = null }) {
    const mt = await call(place, "GET", `/v1/vault/drops/${id}`);
    if (mt.object_id !== id || (await F.objectId(mt.header)) !== id || mt.header.owner !== tipId) throw new Error("This upload is not the one it claims to be.");
    const ctx = await F.openHeader(mt.header, shareIdentity);
    try {
      const record = await F.openRecord(ctx, mt.record);
      const r = await readObject({ get: (path, raw) => call(place, "GET", path, null, { raw }), id, mt, ctx, onProgress, sink, base: "/v1/vault/drops", noReceipt: true });
      return { data: r.data, length: r.length, record, request_id: mt.request_id };
    } finally { F.wipeContext(ctx); }
  }
  const links = async ({ coord, id }) => (await call(coord, "GET", `/v1/coord/links?object_id=${encodeURIComponent(id)}`)).links;
  const ticket = async ({ coord, id, placeId }) => (await call(coord, "POST", "/v1/coord/ticket", { object_id: id, place_id: placeId })).ticket;
  // An upload ticket for a file going into a folder (SPEC sections 16a and 19). For an editor of
  // the shared folder it sits in: { ticket, payer, allowance }, the folder's owner paying; pass it
  // whole from upload's getTicket. Otherwise { ticket }. bytes: the file's size, so a folder
  // owner without room refuses it before the upload.
  const uploadTicket = async ({ coord, id, placeId, folderId = null, bytes = null }) => call(coord, "POST", "/v1/coord/ticket", { object_id: id, place_id: placeId, ...(folderId ? { folder_id: folderId } : {}), ...(Number.isSafeInteger(bytes) ? { bytes } : {}) });
  // A shared folder's owner moves a file an editor added, billed to them, to Trash, without the
  // creator's approval; it is deleted for good 30 days later unless the payer or the creator
  // restores it (SPEC sections 13a and 19). Same changes as trash and restore.
  const payerTrash = ({ coord, id }) => propose({ coord, id, ops: [{ op: "trash" }], retries: 0 });
  const payerRestore = ({ coord, id }) => propose({ coord, id, ops: [{ op: "restore" }], retries: 0 });
  // The creator of a file its payer moved to Trash keeps it at their own cost: out of Trash,
  // billed to the creator from now (their room and standing apply), and taken back from
  // everyone else (the folder's owner and people), so it leaves the shared folder. Returns
  // { kept, taken: [TIP-ID], failed: [{ to, error }] }.
  async function keepAtMyCost({ coord, places, id, identity }) {
    const kept = await propose({ coord, id, ops: [{ op: "keep" }], retries: 0 });
    const st = await status(coord, id);
    const others = [...(st.file?.owners ?? []).map((x) => x.tip_id).filter((t) => t !== tipId).map((t) => ({ to: t, op: "remove-owner" })), ...(st.file?.readers ?? []).map((x) => ({ to: x.tip_id, op: "unshare" }))];
    const taken = [], failed = [];
    for (let i = 0; i < others.length; i += 7) {
      const part = others.slice(i, i + 7);
      try {
        const cur = await status(coord, id);
        const kids = part.flatMap((p) => lockOf(cur, p.to));
        await withKeyAny(places, id, identity, async (ctx, mt) => propose({ coord, id, ...(await withHeader(part.map((p) => ({ op: p.op, to: p.to })), await newHeader(ctx, mt, { removeKids: kids }))), retries: 0 }));
        taken.push(...part.map((p) => p.to));
      } catch (e) { for (const p of part) failed.push({ to: p.to, error: e.message }); }
    }
    return { kept, taken, failed };
  }
  // A file uploaded with a payer ticket names its payer in its history before it goes into the
  // folder (createFileEntry and addVersion do this by themselves).
  async function ensurePayer(coord, objectId) {
    let st; try { st = await status(coord, objectId); } catch { return; }
    if (!st?.payer_pending || st.file?.payer === st.payer_pending) return;
    await propose({ coord, id: objectId, ops: [{ op: "payer", to: st.payer_pending }] });
  }
  // Link a CTID made for this file on the TIP network (media_id is SHAKE-256 of the file).
  const linkCtid = ({ coord, id, ctid, mediaId, as = null }) => propose({ coord, id, as, ops: [{ op: "ctid", ctid, media_id: mediaId }] });
  const unlinkCtid = ({ coord, id, ctid, as = null }) => propose({ coord, id, as, ops: [{ op: "ctid-unlink", ctid }], retries: 0 });

  // A co-owner or reader, on first open: their own symmetric lock beside the file, so it stays
  // open after they change their sharing key. The shared header is not touched.
  async function adoptShare({ places, id, shareIdentity, ownKey }) {
    const mt = await meta(places[0], id); await checkMeta(mt, id);
    if (ownLocks(mt).length) return { changed: false };
    const ctx = await F.openHeader(mt.header, shareIdentity);
    try {
      const me = await F.ownerRecipient(ownKey);
      const stanza = await F.lockFor(ctx, me);
      const lock = SELF.sign({ t: "tip-vault-self-lock", v: 1, object_id: id, to_tip_id: tipId, stanza, at: Date.now() }, deviceSk);
      return { changed: true, results: await toAll(places, `/v1/vault/objects/${id}/self-lock`, { lock }) };
    } finally { F.wipeContext(ctx); }
  }
  const toAll = (places, path, body) => Promise.all(places.map((pl) => call(pl, "POST", path, body).then(() => ({ place: pl.id, ok: true }), (e) => ({ place: pl.id, ok: false, error: e.message }))));

  // Delete: the owner's signed tombstone. Returned so the caller can also hand it to the
  // audit service, which spreads it to every copy.
  async function remove({ places, id }) {
    const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: id, owner: tipId, at: Date.now() }, deviceSk);
    const results = await Promise.all(places.map((pl) => call(pl, "DELETE", `/v1/vault/objects/${id}`, { tombstone: t }).then((r) => ({ place: pl.id, ok: true, purge_after: r.purge_after }), (e) => ({ place: pl.id, ok: false, error: e.message }))));
    return Object.assign(results, { tombstone: t });
  }

  // Compare one file's history across its places (and the audit service, if given). Places only
  // take changes the audit service put in order, so every copy's head must lie on one chain: a
  // copy may be behind (it has not heard of the latest changes yet) but never on another branch.
  // A fork means the audit service, or a place, served different histories; the page warns
  // either way (review B, CR-B-7; the witnessed-heads plan is in SPEC section 15).
  async function compareCopies({ places, id, coord = null }) {
    const copies = await Promise.all(places.map(async (pl) => { try { const mt = await meta(pl, id); return { place: pl.id, seq: mt.seq, head: mt.head, log: mt.log ?? [] }; } catch (e) { return { place: pl.id, error: e.message }; } }));
    const ok = copies.filter((c) => !c.error && Number.isSafeInteger(c.seq));
    if (coord) { try { const s = await status(coord, id); ok.push({ place: "audit", seq: s.seq, head: s.head, log: null }); } catch (e) { copies.push({ place: "audit", error: e.message }); } }
    const longest = ok.filter((c) => c.log).sort((a, b) => b.seq - a.seq)[0];
    let forked = false; const chain = [await startHash(id)];
    if (longest) {
      for (const [i, e] of longest.log.entries()) { if (e.change?.body?.seq !== i + 1 || e.change.body.prev !== chain[i]) { forked = true; break; } chain.push(await changeHash(e.change)); }
      if (chain.length - 1 !== longest.seq || chain[longest.seq] !== longest.head) forked = true;
    }
    const top = Math.max(0, ...ok.map((c) => c.seq));
    // A copy (or the audit service) further along than the longest place log cannot be checked
    // here yet; it makes the others count as behind.
    for (const c of ok) if (c.seq < chain.length && chain[c.seq] !== c.head) forked = true;
    const behind = ok.filter((c) => c.seq < top).map((c) => c.place), unreachable = copies.filter((c) => c.error).map((c) => c.place);
    return { consistent: !forked && !behind.length && !unreachable.length, forked, behind, unreachable, seq: top, copies: [...ok, ...copies.filter((c) => c.error)].map(({ log: _l, ...c }) => c) };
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
  // Who may put files in this vault (shares and ownerships), kept and enforced by the audit
  // service: { nobody, blocked }. setSharing takes { nobody } or { block } or { unblock }.
  const sharing = (coord) => call(coord, "GET", "/v1/coord/sharing");
  const setSharing = (coord, change) => call(coord, "POST", "/v1/coord/sharing", change);

  return { uploadTicket, payerTrash, payerRestore, keepAtMyCost, call, upload, download, record, thumb, meta, status, compareCopies, propose, share, unshare, leave, addOwner, removeOwner, teamLock, teamUnlock, requestDelete, approveDelete, cancelDelete, trash, askTrash, restore, askRestore, cancelRestore, ticket, createFolder, createFileEntry, itemName, renameItem, moveItem, addVersion, selectVersion, trashItem, restoreItem, children, spaceChanges, itemHistory, restorePlan, applyRestorePlan, shareFolder, inviteMember, setMemberRole, removeMember, rotateScopeKey, stopSharing, acceptFolder, leaveFolder, scopeWrap, scopes, allScopes, scopeItems, scopeKeyOf, memberScopeKey, scopeRing, itemKeyOf, scopedName, settleScope, settleAll, settleFile, createLink, revokeLink, links, addComment, removeComment, comments, commentCounts, createDropRequest, revokeDropRequest, dropRequests, waitingDrops, settleDrop, openDrop, linkCtid, unlinkCtid, adoptShare, remove, library, signLibrary, putAccount, sharing, setSharing };
}

// A settle watermark store kept in a Storage (localStorage), one entry per person and shared
// folder, under the SHA-256 of "<TIP-ID>|<folder id>", so the key names neither.
export function settleMarks(storage) {
  const k = async (key) => "tip-vault-settle:" + b64(await sha256(key));
  return {
    async get(key) { try { const v = storage.getItem(await k(key)); return v ? JSON.parse(v) : null; } catch { return null; } },
    async set(key, value) { try { storage.setItem(await k(key), JSON.stringify(value)); } catch {} },
  };
}

// The encrypted account record is readable without sign-in (recovery with the code alone).
export async function fetchAccount(placeUrl, tipId, fetchImpl = fetch) {
  const r = await fetchImpl(`${placeUrl}/v1/vault/account/${encodeURIComponent(tipId)}`);
  if (r.status === 404) return null; if (!r.ok) throw new Error("account lookup failed");
  return (await r.json()).record;
}

// Wrap the per-slot seal keys to the audit service's X-Wing key. v2: the wrap is bound to one
// object id and its creator (HKDF info and AEAD data), so a wrap made for one file can never
// be presented for another (review A, CR-A-7).
const auditWrapLabel = (objectId, owner) => { if (typeof objectId !== "string" || !objectId || typeof owner !== "string" || !owner) throw new Error("object id and owner are required"); return "tip-vault audit seal keys v2|" + objectId + "|" + owner; };
// A shared folder's scope key in an X-Wing envelope to one member's sharing key, bound to the
// folder, the member and the key's epoch.
const scopeLabel = (root, tip, epoch) => `tip-vault scope key v1|${root}|${tip}|${epoch}`;
export async function sealScopeKey(kemPub, root, tip, epoch, key) {
  const label = scopeLabel(root, tip, epoch); const { ct, ss } = kem.encapsulate(kemPub);
  const k = await hkdf(ss, new Uint8Array(32), label + "|" + b64(await sha256(ct))); const iv = randomBytes(12);
  try { return { v: 1, kem: b64(ct), iv: b64(iv), ct: b64(await gcmSeal(k, iv, key, te.encode(label))) }; } finally { k.fill?.(0); ss.fill?.(0); }
}
export async function openScopeKey(env, kemSk, root, tip, epoch) {
  const label = scopeLabel(root, tip, epoch); const ct = unb64(env.kem); const ss = kem.decapsulate(ct, kemSk);
  const k = await hkdf(ss, new Uint8Array(32), label + "|" + b64(await sha256(ct)));
  try { return await gcmOpen(k, unb64(env.iv), unb64(env.ct), te.encode(label)); } finally { k.fill?.(0); ss.fill?.(0); }
}
export async function wrapSealKeysForAudit(sealKeys, auditKemPub, objectId, owner) {
  const label = auditWrapLabel(objectId, owner);
  const { ct, ss } = kem.encapsulate(auditKemPub);
  const { hkdf, gcmSeal, randomBytes } = await import("./util.js");
  const k = await hkdf(ss, new Uint8Array(32), label + "|" + b64(await sha256(ct))); const iv = randomBytes(12);
  return { kem: b64(ct), iv: b64(iv), ct: b64(await gcmSeal(k, iv, te.encode(JSON.stringify(sealKeys)), te.encode(label))) };
}
export async function unwrapSealKeysForAudit(w, auditKemSk, objectId, owner) {
  const label = auditWrapLabel(objectId, owner);
  const { hkdf, gcmOpen } = await import("./util.js");
  const ct = unb64(w.kem); const ss = kem.decapsulate(ct, auditKemSk);
  const k = await hkdf(ss, new Uint8Array(32), label + "|" + b64(await sha256(ct)));
  return JSON.parse(new TextDecoder().decode(await gcmOpen(k, unb64(w.iv), unb64(w.ct), te.encode(label))));
}

// For a file someone else made: did the creator really store it, and was every change that
// gave this TIP-ID access signed by a real owner and put in order by the audit service? keyOf
// returns a TIP-ID's public key valid at a time, keyOf(tipId, at); auditPub is the audit service's signing key, or its key
// ring (lib/rotation.js), so orders signed before a rotation keep checking out. A place
// cannot label a file it made itself as coming from someone else (security review M10).
// isEditor(org, tip, at) reads an organization's roster, for changes an editor made for it.
export async function checkSharedFile(mt, keyOf, myTipId, auditPub, { isEditor = null } = {}) {
  try {
    const rc = mt.receipt; const at = rc?.body?.created_at;
    // The served header, record and id must be the creator's (security review round 3, finding 4).
    if ((await F.objectId(mt.header)) !== mt.object_id || rc?.body?.core_hash !== b64(await F.coreHash(mt.header)) || rc?.body?.record_hash !== b64(await sha256(canon(mt.record)))) return false;
    // The creator's TIP-ID key valid when the file was stored, and each signer's key valid at its
    // own change, so a file shared before someone rotated their key still checks out.
    const cv = await verifyDeviceCert(mt.owner_cert, await keyOf(mt.owner, at), at);
    if (!cv.ok || cv.tipId !== mt.owner || !RECEIPT.verify(rc, cv.devicePub) || rc.body.owner !== mt.owner || rc.body.object_id !== mt.object_id) return false;
    let st = await initialState({ objectId: mt.object_id, creator: mt.owner, header: { stanzas: [] } });
    st.header_hash = rc.body.header_hash;
    for (const e of mt.log ?? []) {
      const b = e.change?.body; const v = await verifyDeviceCert(e.cert, await keyOf(b.by, b.at), b.at);
      if (!v.ok || v.tipId !== b.by || !CHANGE.verify(e.change, v.devicePub)) return false;
      if (!asRing("audit", auditPub).verifyAt(e.seq?.body?.at, (pub) => SEQ.verify(e.seq, pub)) || e.seq.body.seq !== b.seq || e.seq.body.change_hash !== await changeHash(e.change) || e.seq.body.object_id !== mt.object_id) return false;
      ({ state: st } = await applyChange(st, e, null, { headers: false, isEditor }));
    }
    // The person is an owner or reader, a current editor of an owning organization, or an editor
    // of an owning organization who has no team lock yet.
    const asEditor = async () => { if (!isEditor) return false; for (const [org, o] of Object.entries(st.owners)) if (o.kind === "org" && (await isEditor(org, myTipId, Date.now()))) return true; return false; };
    if (st.seq !== mt.seq || (await headerHash(mt.header)) !== st.header_hash) return false;
    return canOpen(st, myTipId) || (await asEditor());
  } catch { return false; }
}
