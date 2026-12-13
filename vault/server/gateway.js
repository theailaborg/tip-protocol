// TIP Vault gateway: the service one storage place runs. It stores sealed bytes only and
// never sees a file key. It runs on its own machine, never next to a TIP validator.
import http from "node:http";
import { createHash, timingSafeEqual } from "node:crypto";
import { createFsStore, OBJECT_OVERHEAD } from "./store-fs.js";
import { createBrake } from "./brake.js";
import { createIdentityResolver } from "./identity.js";
import { b64, unb64, concat, canon, sha256 } from "../lib/util.js";
import { objectId, coreHash, coreCanon, checkHeaderShape, TAG, SEG_SMALL, SEG_LARGE } from "../lib/format.js";
import { verifyDeviceCert, verifyAccountRecord } from "../lib/keys.js";
import { parseCertHeader, verifyRequestSig, precheck, MAX_SKEW_MS } from "../lib/request.js";
import { receipt as RECEIPT, grant as GRANT, headerUpdate as HDR, library as LIB, tombstone as TOMB, selfLock as SELF, headerHash, grantActive, newestGrants } from "../lib/signed.js";
import { AUDIT_BLOCK, createLeafBuilder, levelsFromLeaves, rootOf, prove } from "../lib/merkle.js";

export const VERSION = "0.2.0";
const HTTPError = (status, message) => Object.assign(new Error(message), { status });
const isStr = (x, max = 4096) => typeof x === "string" && x.length <= max;
export const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;

export async function createGateway(cfg) {
  const store = cfg.store ?? createFsStore(cfg.dataDir);
  await store.init();
  const brake = cfg.brake ?? createBrake({ dataDir: cfg.dataDir });
  const identity = cfg.identity ?? createIdentityResolver({ baseUrl: cfg.identityUrl });
  const identityAt = identity.at ?? ((t) => identity(t));
  const auditPub = cfg.auditPub ?? null;
  const placeId = cfg.placeId;
  const quotaBytes = cfg.quotaBytes ?? 10 * 2 ** 30;
  const purgeDelayMs = cfg.purgeDelayMs ?? 7 * 24 * 3600 * 1000;
  const uploadTtlMs = cfg.uploadTtlMs ?? 24 * 3600 * 1000;
  const maxConcurrent = cfg.maxConcurrentUploads ?? 3;
  const maxObjects = cfg.maxObjectsPerOwner ?? 100000;
  const maxInflightPerIp = cfg.maxInflightPerIp ?? 16, maxInflight = cfg.maxInflight ?? 256;
  const now = cfg.now ?? (() => Date.now());
  const nonces = new Map();
  const ipHits = new Map(), inflight = new Map(); let inflightAll = 0;
  const levelCache = new Map();
  const ownerLocks = new Map();
  async function lockOwner(owner) {
    const prev = ownerLocks.get(owner) ?? Promise.resolve(); let release;
    const mine = new Promise((r) => { release = r; }); const chained = prev.then(() => mine);
    ownerLocks.set(owner, chained); await prev;
    return () => { release(); if (ownerLocks.get(owner) === chained) ownerLocks.delete(owner); };
  }

  // ---------- helpers
  const readBody = (req, limit) => new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on("data", (c) => { n += c.length; if (n > limit) { reject(HTTPError(413, "That request is too large.")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => resolve(new Uint8Array(Buffer.concat(chunks)))); req.on("error", reject);
  });
  const json = (res, status, obj) => { res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" }); res.end(JSON.stringify(obj)); };
  const bytes = (res, buf) => { res.writeHead(200, { "content-type": "application/octet-stream", "content-length": buf.length, "cache-control": "private, no-store", "x-content-type-options": "nosniff" }); res.end(buf); };
  const parseJson = (b) => { try { return JSON.parse(new TextDecoder().decode(b)); } catch { throw HTTPError(400, "That request is not valid JSON."); } };
  const rateLimit = (key, max) => { const t = Math.floor(now() / 60000); const k = key + "|" + t; const v = (ipHits.get(k) ?? 0) + 1; ipHits.set(k, v); if (ipHits.size > 50000) ipHits.clear(); if (v > max) throw HTTPError(429, "Too many requests. Try again in a minute."); };

  // A certificate checked against the TIP-ID key valid at time `at` (the statement's own time
  // for statements the audit service relays, so a later key change does not break repair).
  async function certAt(cert, at) {
    const tipId = cert?.body?.tip_id; if (!TIP_ID_RE.test(tipId ?? "")) throw HTTPError(401, "Missing certificate.");
    let pub; try { pub = await identityAt(tipId, at); } catch { throw HTTPError(401, "This TIP-ID could not be checked right now."); }
    const v = await verifyDeviceCert(cert, pub, at);
    if (!v.ok) throw HTTPError(401, "Device certificate refused: " + v.why + ".");
    return v;
  }
  async function certNow(cert) {
    const tipId = cert?.body?.tip_id; if (!TIP_ID_RE.test(tipId ?? "")) throw HTTPError(401, "Missing certificate.");
    let pub; try { pub = await identity(tipId); } catch { throw HTTPError(401, "This TIP-ID could not be checked right now."); }
    const v = await verifyDeviceCert(cert, pub, now());
    if (!v.ok) throw HTTPError(401, "Device certificate refused: " + v.why + ".");
    return v;
  }

  async function authenticate(req, path, body) {
    const h = req.headers;
    if (h["x-tip-vault-service"] === "audit") {
      if (!auditPub) throw HTTPError(401, "Service access is not configured.");
      const r = await verifyRequestSig({ method: req.method, path, body, headers: h, devicePub: auditPub, aud: placeId, now: now() });
      if (!r.ok) throw HTTPError(401, "Service signature refused: " + r.why + ".");
      useNonce(r.nonce, r.ts);
      return { service: true };
    }
    if (!h["x-tip-vault-cert"]) throw HTTPError(401, "Sign in to your vault first.");
    let cert; try { cert = parseCertHeader(h["x-tip-vault-cert"]); } catch { throw HTTPError(401, "Unreadable certificate."); }
    const v = await certNow(cert);
    const r = await verifyRequestSig({ method: req.method, path, body, headers: h, devicePub: v.devicePub, aud: placeId, now: now() });
    if (!r.ok) throw HTTPError(401, "Request refused: " + r.why + ".");
    useNonce(r.nonce, r.ts);
    return { tipId: v.tipId, devicePub: v.devicePub, cert };
  }
  function useNonce(n, ts) {
    const t = now(); if (nonces.size > 200000) for (const [k, e] of nonces) if (e < t) nonces.delete(k);
    if (nonces.has(n)) throw HTTPError(401, "This request was already used.");
    nonces.set(n, ts + 10 * 60 * 1000);
  }

  const activeGrants = (m) => newestGrants(m.grants ?? []).filter((g) => grantActive(g.grant));
  const isOwner = (a, m) => !!a.tipId && m.owner === a.tipId;
  const grantOf = (a, m) => (a.tipId ? activeGrants(m).find((g) => g.grant.body.to_tip_id === a.tipId) : null);
  function mustRead(a, m) { if (!(a.service || isOwner(a, m) || grantOf(a, m))) throw HTTPError(404, "No such file."); }
  async function loadMeta(id) { const m = await store.getMeta(id); if (!m || m.state === "purged") throw HTTPError(404, "No such file."); return m; }
  const segSize = (m) => m.header.seg;
  const expectedLen = (m, i) => (i < m.n - 1 ? segSize(m) + TAG : m.stored_len - (segSize(m) + TAG) * (m.n - 1));

  // A signed statement plus the device certificate that signed it, checked at a given time.
  const KINDS = { receipt: RECEIPT, grant: GRANT, header: HDR, library: LIB, tombstone: TOMB, self: SELF };
  async function checkSigned(kind, s, cert, at) {
    if (!s?.body) throw HTTPError(400, `Missing ${kind}.`);
    const v = await certAt(cert, at);
    if (!KINDS[kind].verify(s, v.devicePub)) throw HTTPError(400, `The ${kind} signature does not verify.`);
    return v;
  }
  // A statement about a file relayed by the audit service must be dated after the file was
  // stored (the owner's receipt) and not in the future. An old device key, or a TIP-ID key
  // rotated out before the file existed, cannot sign for it (security review round 2, H2).
  function inWindow(mt, at) {
    const from = mt?.receipt?.body?.created_at ?? mt?.created_at ?? 0;
    if (!Number.isSafeInteger(at) || at < from || at > now() + MAX_SKEW_MS) throw HTTPError(400, "That statement is dated outside this file's life.");
    return at;
  }
  function checkStanzaShape(h) { try { checkHeaderShape(h); } catch (e) { throw HTTPError(400, "Bad header: " + e.message + "."); } }
  async function verifyGrantFor(id, owner, g, cert, mt) {
    if (mt) inWindow(mt, g?.body?.issued_at);
    const v = await checkSigned("grant", g, cert, g?.body?.issued_at);
    if (v.tipId !== owner || g.body.owner !== owner || g.body.object_id !== id || !["read", "none"].includes(g.body.perms) || !isStr(g.body.to_tip_id, 128)) throw HTTPError(403, "Only the owner can share or unshare this file.");
  }

  // ---------- routes
  async function route(req, res) {
    const url = new URL(req.url, "http://x"); const path = url.pathname; const m = req.method;
    const seg = path.split("/").filter(Boolean);
    if (seg[0] !== "v1" || seg[1] !== "vault") throw HTTPError(404, "Not found.");
    const ip = req.socket.remoteAddress ?? "";
    // Every request counts against its address before any lookup or signature check.
    rateLimit("ip|" + ip, cfg.ipPerMinute ?? 2400);

    if (m === "GET" && seg[2] === "health" && seg.length === 3) return json(res, 200, { ok: true, version: VERSION, place_id: placeId, region: cfg.region, domain: cfg.domain, brake: brake.state() });

    // Encrypted account record: readable without sign-in, so recovery needs only the code
    // and a signed-in TIP-ID. It contains only wrapped keys; library state is not shown.
    if (m === "GET" && seg[2] === "account" && seg.length === 4) {
      rateLimit("acct|" + ip, 30);
      let tip; try { tip = decodeURIComponent(seg[3]); } catch { throw HTTPError(400, "Bad TIP-ID."); }
      if (!TIP_ID_RE.test(tip)) throw HTTPError(400, "Bad TIP-ID.");
      const rec = await store.getAccount(tip);
      if (!rec) return json(res, 404, { error: "No vault for this TIP-ID here." });
      const { library_state: _l, ...pub } = rec;
      return json(res, 200, { record: pub });
    }

    // Cheap checks before reading any body (security review M12).
    if (m !== "GET") { const why = precheck(req.headers, now()); if (why) throw HTTPError(401, "Request refused: " + why + "."); }
    const isSegPut = m === "PUT" && seg[2] === "objects" && seg[4] === "segments";
    const limit = isSegPut ? SEG_LARGE + TAG : seg[4] === "thumb" ? 65536 + 64 : 2 * 2 ** 20;
    const body = m === "GET" ? new Uint8Array(0) : await readBody(req, limit);
    const a = await authenticate(req, path + url.search, body);
    rateLimit((a.tipId ?? "svc") + "|" + ip, a.service ? 100000 : 600);

    if (m === "PUT" && seg[2] === "account" && seg.length === 3) {
      const { record } = parseJson(body);
      if (!record || !isStr(record.tip_id, 128) || !Array.isArray(record.wraps) || record.wraps.length > 32) throw HTTPError(400, "Bad account record.");
      if (a.service || record.tip_id !== a.tipId) throw HTTPError(403, "You can only store your own account record.");
      if (!verifyAccountRecord(record)) throw HTTPError(400, "The account record is not signed by its own account key.");
      const prev = await store.getAccount(record.tip_id);
      if (prev) {
        // Only the holder of the same master key may replace a record, and only forward.
        if (record.acct_pub !== prev.acct_pub) throw HTTPError(409, "A vault already exists for this TIP-ID. Recover it with your code instead of setting up again.");
        if (!(record.epoch > prev.epoch)) return json(res, 200, { ok: true, state: "already newer" });
      }
      const { library_state: _drop, ...clean } = record;
      await store.putAccount(record.tip_id, { ...clean, library_state: prev?.library_state ?? null });
      return json(res, 200, { ok: true });
    }

    if (m === "POST" && seg[2] === "objects" && seg.length === 3) {
      const b = parseJson(body);
      const { object_id: id, header, record, slot, n, stored_len, places } = b;
      if (!a.service && brake.engaged) { res.setHeader("retry-after", "60"); throw HTTPError(503, "This place is busy. Your upload will retry by itself."); }
      if (!isStr(id, 64)) throw HTTPError(400, "Missing object id.");
      if (await store.getTombstone(id)) throw HTTPError(410, "This file was deleted.");
      if (!header || await objectId(header) !== id) throw HTTPError(400, "The object id does not match the header.");
      checkStanzaShape(header);
      if (!a.service && header.owner !== a.tipId) throw HTTPError(403, "You can only store files you own.");
      if (!Number.isSafeInteger(slot) || slot < 0 || slot > 7) throw HTTPError(400, "Bad place slot.");
      const stride = header.seg + TAG;
      if (![SEG_SMALL, SEG_LARGE].includes(header.seg) || !Number.isSafeInteger(n) || n < 1 || !Number.isSafeInteger(stored_len) || stored_len - stride * (n - 1) < TAG + 1 || stored_len > stride * n) throw HTTPError(400, "Bad size.");
      if (!record || !isStr(record.iv, 64) || !isStr(record.ct, 1 << 20)) throw HTTPError(400, "Bad file record.");
      let owner = a.tipId, receipt = null, ownerCert = null, headerUpdateSaved = null, grants = [], counter = 0;
      if (a.service) {
        // A copy relayed by the audit service must carry the owner's own signed history
        // (security review H3, M9): the receipt, any header change, and every grant.
        receipt = b.receipt; ownerCert = b.owner_cert;
        const rv = await checkSigned("receipt", receipt, ownerCert, receipt?.body?.created_at);
        const rb = receipt.body; owner = rb.owner;
        if (header.owner !== owner) throw HTTPError(400, "The header names another owner.");
        if (rv.tipId !== owner || rb.object_id !== id || rb.core_hash !== b64(await coreHash(header)) || rb.stored_len !== stored_len || rb.n !== n || rb.record_hash !== b64(await sha256(canon(record)))) throw HTTPError(400, "The receipt does not match this file.");
        counter = Number.isSafeInteger(b.header_counter) ? b.header_counter : 0;
        if (counter === 0) { if (rb.header_hash !== await headerHash(header)) throw HTTPError(400, "The header is not the one the owner stored."); }
        else {
          const hu = b.header_update; inWindow({ receipt }, hu?.update?.body?.at); const hv = await checkSigned("header", hu?.update, hu?.cert, hu?.update?.body?.at);
          if (hv.tipId !== owner || hu.update.body.object_id !== id || hu.update.body.header_hash !== await headerHash(header) || hu.update.body.counter !== counter) throw HTTPError(400, "The header change is not signed by the owner.");
          headerUpdateSaved = hu;
        }
        for (const g of Array.isArray(b.grants) ? b.grants.slice(0, 256) : []) {
          await verifyGrantFor(id, owner, g.grant, g.cert, { receipt });
          let self_lock = null;
          if (g.self_lock && Number.isSafeInteger(g.self_lock.lock?.body?.at) && g.self_lock.lock.body.at >= rb.created_at && g.self_lock.lock.body.at <= now() + MAX_SKEW_MS) { const sv = await checkSigned("self", g.self_lock.lock, g.self_lock.cert, g.self_lock.lock?.body?.at); if (sv.tipId === g.grant.body.to_tip_id && g.self_lock.lock.body.object_id === id) self_lock = g.self_lock; }
          grants.push({ grant: g.grant, cert: g.cert, self_lock });
        }
      }
      if (!isStr(owner, 128)) throw HTTPError(400, "Missing owner.");
      const existing = await store.getMeta(id);
      if (existing && existing.owner !== owner) throw HTTPError(409, "This object id is taken.");
      if (existing && existing.state === "stored") return json(res, 200, { ok: true, state: "stored" });
      // Copies the audit service makes count toward the owner's allowance too (review M13).
      // One upload start at a time per owner, so the checks below cannot be raced.
      const release = await lockOwner(owner);
      try {
        const mine = store.ownerObjects(owner);
        if (mine.length >= maxObjects) throw HTTPError(413, "You have reached the number of files this place keeps for one person.");
        const used = await store.usedBytes(owner);
        if (used + stored_len + (record.ct?.length ?? 0) + OBJECT_OVERHEAD > quotaBytes) throw HTTPError(413, "This would go over your storage allowance.");
        if (!a.service) {
          const open = mine.filter((x) => x.state === "uploading" && x.expires_at > now()).length;
          if (open >= maxConcurrent) throw HTTPError(429, `You can upload ${maxConcurrent} files at a time. Wait for one to finish.`);
        }
        await store.putMeta(id, { id, owner, header, header_hash: await headerHash(header), header_counter: counter, header_update: headerUpdateSaved, receipt, owner_cert: ownerCert, record, slot, n, stored_len, places: Array.isArray(places) ? places.filter((x) => isStr(x, 64)).slice(0, 16) : [], grants, state: "uploading", created_at: now(), expires_at: now() + uploadTtlMs });
      } finally { release(); }
      return json(res, 201, { ok: true, state: "uploading" });
    }

    if (seg[2] === "objects" && isStr(seg[3], 64)) {
      const id = seg[3];
      if (m === "PUT" && seg[4] === "segments" && seg.length === 6) {
        const mt = await loadMeta(id); const i = Number(seg[5]);
        if (!(a.service || isOwner(a, mt)) || mt.state !== "uploading") throw HTTPError(403, "You cannot add to this file.");
        if (a.service ? !brake.allowRepair(body.length) : brake.engaged) { res.setHeader("retry-after", "30"); throw HTTPError(503, "This place is busy. Retrying shortly."); }
        if (!Number.isSafeInteger(i) || i < 0 || i >= mt.n) throw HTTPError(400, "Bad segment number.");
        if (body.length !== expectedLen(mt, i)) throw HTTPError(400, "Segment has the wrong length.");
        await store.putSegment(id, i, body);
        return json(res, 200, { ok: true });
      }
      if (m === "PUT" && seg[4] === "thumb") {
        const mt = await loadMeta(id); if (!(a.service || isOwner(a, mt))) throw HTTPError(403, "Not yours.");
        if (mt.state !== "uploading" && (await store.getThumb(id))) throw HTTPError(409, "The thumbnail is already stored.");
        if (![12 + 16384 + 16, 12 + 65536 + 16].includes(body.length)) throw HTTPError(400, "Bad thumbnail size.");
        await store.putThumb(id, body); return json(res, 200, { ok: true });
      }
      if (m === "POST" && seg[4] === "complete") {
        const mt = await loadMeta(id); const b = parseJson(body);
        if (!(a.service || isOwner(a, mt))) throw HTTPError(403, "Not yours.");
        if (mt.state === "stored") return json(res, 200, { ok: true, state: "stored" });
        let rcpt = mt.receipt, ownerCert = mt.owner_cert;
        if (!a.service) {
          rcpt = b.receipt; ownerCert = a.cert;
          const rv = await checkSigned("receipt", rcpt, ownerCert, now());
          const rb = rcpt.body;
          if (!Number.isSafeInteger(rb.created_at) || Math.abs(now() - rb.created_at) > MAX_SKEW_MS) throw HTTPError(400, "The receipt must be dated now.");
          if (rb.object_id !== id || rb.owner !== mt.owner || rv.tipId !== mt.owner || rb.core_hash !== b64(await coreHash(mt.header)) || rb.stored_len !== mt.stored_len || rb.n !== mt.n || rb.record_hash !== b64(await sha256(canon(mt.record))) || rb.header_hash !== mt.header_hash) throw HTTPError(400, "The receipt does not match this file.");
        }
        if (!isStr(b.place_root, 64) || unb64(b.place_root).length !== 32) throw HTTPError(400, "Bad root.");
        const lb = createLeafBuilder();
        for (let i = 0; i < mt.n; i++) { const s = await store.getSegment(id, i); if (!s) throw HTTPError(409, `Segment ${i} is missing.`); await lb.push(s); }
        const leaves = await lb.finish();
        if (b64(await rootOf(await levelsFromLeaves(leaves))) !== b.place_root) throw HTTPError(422, "The stored bytes do not match the expected root.");
        await store.putLeaves(id, concat(...leaves));
        Object.assign(mt, { receipt: rcpt, owner_cert: ownerCert, place_root: b.place_root, state: "stored", stored_at: now() }); delete mt.expires_at;
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true, state: "stored" });
      }
      if (m === "GET" && seg.length === 4) {
        const mt = await loadMeta(id); mustRead(a, mt);
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        const mine = a.service || isOwner(a, mt);
        const grants = mine ? newestGrants(mt.grants) : activeGrants(mt).filter((g) => g.grant.body.to_tip_id === a.tipId);
        return json(res, 200, { object_id: id, owner: mt.owner, header: mt.header, header_hash: mt.header_hash, header_counter: mt.header_counter, header_update: mt.header_update, receipt: mt.receipt, owner_cert: mt.owner_cert, record: mt.record, slot: mt.slot, n: mt.n, stored_len: mt.stored_len, place_root: mt.place_root, places: mt.places, grants, state: mt.state, created_at: mt.created_at, has_thumb: !!(await store.getThumb(id)), legal_hold: !!mt.legal_hold, purge_after: mt.purge_after ?? null });
      }
      if (m === "GET" && seg[4] === "segments" && seg.length === 6) {
        const mt = await loadMeta(id); mustRead(a, mt);
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        if (mt.state !== "stored" && !a.service) throw HTTPError(409, "This file is not ready yet.");
        const s = await store.getSegment(id, Number(seg[5])); if (!s) throw HTTPError(404, "No such segment.");
        return bytes(res, s);
      }
      if (m === "GET" && seg[4] === "thumb") {
        const mt = await loadMeta(id); mustRead(a, mt);
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        const t = await store.getThumb(id); if (!t) throw HTTPError(404, "No thumbnail."); return bytes(res, t);
      }
      if (m === "PUT" && seg[4] === "header") {
        // Only the owner changes the shared header (security review H2). People a file is
        // shared with keep their own lock beside their grant instead (POST self-lock).
        const mt = await loadMeta(id); const b = parseJson(body);
        const cert = a.service ? b.cert : a.cert;
        if (a.service) inWindow(mt, b.update?.body?.at);
        const v = await checkSigned("header", b.update, cert, a.service ? b.update?.body?.at : now());
        if (v.tipId !== mt.owner) throw HTTPError(403, "Only the owner can change who holds a lock.");
        const u = b.update.body, h = b.header;
        checkStanzaShape(h);
        if (u.object_id !== id || coreCanon(h) !== coreCanon(mt.header)) throw HTTPError(400, "The fixed part of the header cannot change.");
        if (u.header_hash !== await headerHash(h)) throw HTTPError(400, "Header hash mismatch.");
        if (u.counter <= mt.header_counter) return json(res, 200, { ok: true, state: "already newer" });
        if (!a.service && (u.counter !== mt.header_counter + 1 || u.prev_header_hash !== mt.header_hash)) throw HTTPError(409, "Header changed meanwhile. Reload and try again.");
        mt.header = h; mt.header_hash = u.header_hash; mt.header_counter = u.counter; mt.header_update = { update: b.update, cert };
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true, header_counter: mt.header_counter });
      }
      if (m === "POST" && seg[4] === "grants") {
        // A grant gives access ("read"); a signed grant with "none" removes it. Newest wins.
        const mt = await loadMeta(id); const b = parseJson(body);
        const cert = a.service ? b.cert : a.cert;
        await verifyGrantFor(id, mt.owner, b.grant, cert, a.service ? mt : null);
        if (!a.service && Math.abs(now() - b.grant.body.issued_at) > MAX_SKEW_MS) throw HTTPError(400, "A grant must be dated now.");
        if (!a.service && !isOwner(a, mt)) throw HTTPError(403, "Only the owner can share this file.");
        if (!mt.grants.some((g) => g.grant.sig === b.grant.sig)) mt.grants.push({ grant: b.grant, cert, self_lock: null });
        const keep = newestGrants(mt.grants);
        mt.grants = keep.concat(mt.grants.filter((g) => !keep.includes(g)).slice(-32));
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true });
      }
      if (m === "POST" && seg[4] === "self-lock") {
        const mt = await loadMeta(id); const b = parseJson(body);
        const cert = a.service ? b.cert : a.cert;
        if (a.service) inWindow(mt, b.lock?.body?.at);
        const v = await checkSigned("self", b.lock, cert, a.service ? b.lock?.body?.at : now());
        const L = b.lock.body;
        const g = activeGrants(mt).find((x) => x.grant.body.to_tip_id === v.tipId);
        if (!g || L.object_id !== id || L.to_tip_id !== v.tipId) throw HTTPError(403, "You do not have access to this file.");
        if (L.stanza?.t !== "sym" || !isStr(L.stanza.kid, 64) || !L.stanza.kid.startsWith("sym:") || !isStr(L.stanza.iv, 32) || !isStr(L.stanza.wk, 128)) throw HTTPError(400, "Bad lock.");
        g.self_lock = { lock: b.lock, cert };
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true });
      }
      if (m === "DELETE" && seg.length === 4) {
        // A deletion needs a file that exists here and its owner's signature (review H5).
        const mt = await loadMeta(id); const b = parseJson(body);
        const cert = a.service ? b.cert : a.cert;
        if (a.service) inWindow(mt, b.tombstone?.body?.at);
        const v = await checkSigned("tombstone", b.tombstone, cert, a.service ? b.tombstone?.body?.at : now());
        const t = b.tombstone.body;
        if (t.object_id !== id || t.owner !== mt.owner || v.tipId !== mt.owner) throw HTTPError(403, "Only the owner can delete this file.");
        await store.putTombstone(id, { tombstone: b.tombstone, cert, at: now(), owner: mt.owner });
        // The purge clock starts when this place receives the deletion, never at a date the
        // signer chose (security review round 2, H2).
        if (mt.state !== "deleted") { mt.state = "deleted"; mt.purge_after = now() + purgeDelayMs; await store.putMeta(id, mt); }
        return json(res, 200, { ok: true, purge_after: mt.purge_after });
      }
    }

    if (m === "GET" && seg[2] === "library" && seg.length === 3) {
      if (!a.tipId) throw HTTPError(403, "Owners only.");
      const out = [], shared = [];
      for (const x of [...store.ownerObjects(a.tipId).map((e) => e.id), ...store.granteeObjects(a.tipId)]) {
        const mt = await store.getMeta(x); if (!mt || mt.state === "purged") continue;
        if (mt.owner === a.tipId) out.push({ object_id: x, header_hash: mt.header_hash, state: mt.state, stored_len: mt.stored_len, created_at: mt.created_at, record: mt.record, slot: mt.slot, places: mt.places, deleted: mt.state === "deleted" });
        else if (mt.state === "stored" && activeGrants(mt).some((g) => g.grant.body.to_tip_id === a.tipId)) shared.push({ object_id: x, owner: mt.owner, header_hash: mt.header_hash, record: mt.record, stored_len: mt.stored_len });
      }
      const acct = await store.getAccount(a.tipId);
      return json(res, 200, { objects: out, shared_with_me: shared, library_state: acct?.library_state ?? null });
    }
    if (m === "PUT" && seg[2] === "library" && seg.length === 3) {
      if (a.service) throw HTTPError(403, "Owners only.");
      const b = parseJson(body); const cert = a.cert;
      const v = await checkSigned("library", b.state, cert, now());
      if (b.state.body.owner !== v.tipId) throw HTTPError(403, "Not your library.");
      const acct = await store.getAccount(v.tipId); if (!acct) throw HTTPError(404, "Set up your vault first.");
      if (acct.library_state && b.state.body.counter <= acct.library_state.state.body.counter) return json(res, 200, { ok: true, state: "already newer" });
      acct.library_state = { state: b.state, cert }; await store.putAccount(v.tipId, acct);
      return json(res, 200, { ok: true });
    }

    if (m === "GET" && seg[2] === "audit" && isStr(seg[3], 64)) {
      if (!a.service) throw HTTPError(403, "Audit service only.");
      const id = seg[3]; const mt = await store.getMeta(id);
      const tomb = await store.getTombstone(id);
      // The audit service learns about deletions here, even ones made directly at places.
      if (tomb && (!mt || mt.state === "deleted" || mt.state === "purged")) return json(res, 410, { error: "deleted", tombstone: tomb.tombstone, cert: tomb.cert });
      if (!mt || mt.state === "purged") throw HTTPError(404, "No such file.");
      if (mt.state !== "stored") throw HTTPError(409, "Not stored.");
      const idx = (url.searchParams.get("idx") ?? "").split(",").filter(Boolean).map(Number);
      if (!idx.length || idx.length > 512 || idx.some((x) => !Number.isSafeInteger(x) || x < 0)) throw HTTPError(400, "Bad block list.");
      const raw = await store.getLeaves(id); if (!raw) throw HTTPError(500, "Leaves missing.");
      let lv = levelCache.get(id);
      if (!lv) { const leaves = []; for (let o = 0; o < raw.length; o += 32) leaves.push(raw.subarray(o, o + 32)); lv = await levelsFromLeaves(leaves); levelCache.set(id, lv); if (levelCache.size > 64) levelCache.delete(levelCache.keys().next().value); }
      const nBlocks = lv[0].length; const stride = segSize(mt) + TAG;
      const answers = [];
      for (const i of idx) {
        if (i >= nBlocks) throw HTTPError(400, "Block out of range.");
        const start = i * AUDIT_BLOCK, end = Math.min(start + AUDIT_BLOCK, mt.stored_len);
        const parts = []; let pos = start;
        while (pos < end) { const si = Math.floor(pos / stride), so = pos - si * stride; const s = await store.getSegment(id, si); if (!s) throw HTTPError(500, "Segment missing."); const take = Math.min(end - pos, s.length - so); parts.push(s.subarray(so, so + take)); pos += take; }
        answers.push({ i, block: b64(concat(...parts)), path: prove(lv, i).map((p) => ({ left: p.left, h: b64(p.h) })) });
      }
      return json(res, 200, { object_id: id, n_blocks: nBlocks, answers });
    }
    throw HTTPError(404, "Not found.");
  }

  async function adminRoute(req, res) {
    // Legal hold, with a separate admin token (hash configured, never the token itself).
    const tok = req.headers["x-tip-vault-admin"] ?? "";
    const want = cfg.adminTokenSha256 ? Buffer.from(cfg.adminTokenSha256, "hex") : null;
    const got = createHash("sha256").update(String(tok)).digest();
    if (!want || want.length !== got.length || !timingSafeEqual(want, got)) throw HTTPError(401, "Not authorized.");
    const b = parseJson(await readBody(req, 4096));
    const mt = await store.getMeta(b.object_id); if (!mt) throw HTTPError(404, "No such file.");
    mt.legal_hold = !!b.hold; mt.legal_hold_note = String(b.note ?? "").slice(0, 200); await store.putMeta(b.object_id, mt);
    return json(res, 200, { ok: true, legal_hold: mt.legal_hold });
  }

  async function sweep() {
    const t = now();
    for (const id of await store.listObjects()) {
      const mt = await store.getMeta(id); if (!mt) continue;
      if (mt.state === "uploading" && mt.expires_at < t) { await store.deleteObjectData(id); continue; }
      if (mt.state === "deleted" && mt.purge_after <= t && !mt.legal_hold) { await store.deleteObjectData(id); levelCache.delete(id); }
    }
  }

  const server = http.createServer(async (req, res) => {
    res.setHeader("access-control-allow-origin", cfg.corsOrigin ?? "*");
    res.setHeader("access-control-allow-headers", "content-type, x-tip-vault-cert, x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig, x-tip-vault-aud");
    res.setHeader("access-control-allow-methods", "GET, PUT, POST, DELETE, OPTIONS");
    if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
    const ip = req.socket.remoteAddress ?? "";
    const mine = (inflight.get(ip) ?? 0);
    if (mine >= maxInflightPerIp || inflightAll >= maxInflight) { res.writeHead(503, { "retry-after": "5", "content-type": "application/json" }); return res.end('{"error":"This place is busy. Try again shortly."}'); }
    inflight.set(ip, mine + 1); inflightAll++;
    try {
      if (req.url.startsWith("/v1/vault/admin/")) return await adminRoute(req, res);
      await route(req, res);
    } catch (e) {
      const status = e.status ?? 500;
      if (status === 500 && !cfg.quiet) console.error("[vault]", e);
      if (!res.headersSent) json(res, status, { error: status === 500 ? "Something went wrong on this place. Try again." : e.message });
    } finally { const v = (inflight.get(ip) ?? 1) - 1; if (v <= 0) inflight.delete(ip); else inflight.set(ip, v); inflightAll--; }
  });
  const sweeper = setInterval(() => sweep().catch(() => {}), cfg.sweepMs ?? 60000); sweeper.unref?.();
  await new Promise((r) => server.listen(cfg.port ?? 0, cfg.host ?? "127.0.0.1", r));
  return { server, store, brake, sweep, port: server.address().port, async close() { clearInterval(sweeper); brake.stop?.(); await new Promise((r) => server.close(r)); } };
}

// Run as a service: configuration only from the environment.
if (import.meta.url === `file://${process.argv[1]}`) {
  const env = process.env;
  const staticMap = env.VAULT_IDENTITY_FILE ? JSON.parse((await import("node:fs")).readFileSync(env.VAULT_IDENTITY_FILE, "utf8")) : null;
  const g = await createGateway({
    port: Number(env.VAULT_PORT ?? 7600), host: env.VAULT_HOST ?? "0.0.0.0", dataDir: env.VAULT_DATA_DIR ?? "./data",
    placeId: env.VAULT_PLACE_ID ?? "local", region: env.VAULT_REGION ?? "local", domain: env.VAULT_DOMAIN ?? "local",
    identity: createIdentityResolver({ baseUrl: env.VAULT_IDENTITY_URL ?? "http://localhost:4000", staticMap }),
    auditPub: env.VAULT_AUDIT_PUB ? unb64(env.VAULT_AUDIT_PUB) : null,
    adminTokenSha256: env.VAULT_ADMIN_TOKEN_SHA256, quotaBytes: env.VAULT_QUOTA_BYTES ? Number(env.VAULT_QUOTA_BYTES) : undefined,
    purgeDelayMs: env.VAULT_PURGE_DELAY_MS ? Number(env.VAULT_PURGE_DELAY_MS) : undefined, corsOrigin: env.VAULT_CORS_ORIGIN,
  });
  console.log(`[vault] place ${env.VAULT_PLACE_ID ?? "local"} listening on ${g.port}`);
}
