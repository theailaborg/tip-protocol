// TIP Vault gateway: the service one storage place runs. It stores sealed bytes only and
// never sees a file key. It runs on its own machine, never next to a TIP validator.
import http from "node:http";
import { createHash, timingSafeEqual } from "node:crypto";
import { createFsStore } from "./store-fs.js";
import { createBrake } from "./brake.js";
import { createIdentityResolver } from "./identity.js";
import { b64, unb64, te, concat, canon, sha256 } from "../lib/util.js";
import { objectId, coreHash, coreCanon, TAG, SEG_SMALL, SEG_LARGE } from "../lib/format.js";
import { verifyDeviceCert } from "../lib/keys.js";
import { parseCertHeader, verifyRequestSig } from "../lib/request.js";
import { receipt as RECEIPT, grant as GRANT, headerUpdate as HDR, library as LIB, tombstone as TOMB, headerHash } from "../lib/signed.js";
import { AUDIT_BLOCK, createLeafBuilder, levelsFromLeaves, rootOf, prove } from "../lib/merkle.js";
import { sig as SIG, CTX } from "../lib/pq.js";

export const VERSION = "0.1.0";
const HTTPError = (status, message) => Object.assign(new Error(message), { status });

export async function createGateway(cfg) {
  const store = cfg.store ?? createFsStore(cfg.dataDir);
  await store.init();
  const brake = cfg.brake ?? createBrake({ dataDir: cfg.dataDir });
  const identity = cfg.identity ?? createIdentityResolver({ baseUrl: cfg.identityUrl });
  const auditPub = cfg.auditPub ?? null;
  const quotaBytes = cfg.quotaBytes ?? 10 * 2 ** 30;
  const purgeDelayMs = cfg.purgeDelayMs ?? 7 * 24 * 3600 * 1000;
  const uploadTtlMs = cfg.uploadTtlMs ?? 24 * 3600 * 1000;
  const maxConcurrent = cfg.maxConcurrentUploads ?? 3;
  const now = cfg.now ?? (() => Date.now());
  const nonces = new Map(); // nonce -> expiry
  const ipHits = new Map();
  const levelCache = new Map();

  // ---------- helpers
  const readBody = (req, limit) => new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on("data", (c) => { n += c.length; if (n > limit) { reject(HTTPError(413, "That request is too large.")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => resolve(new Uint8Array(Buffer.concat(chunks)))); req.on("error", reject);
  });
  const json = (res, status, obj) => { const b = JSON.stringify(obj); res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff" }); res.end(b); };
  const bytes = (res, buf) => { res.writeHead(200, { "content-type": "application/octet-stream", "content-length": buf.length, "cache-control": "private, max-age=31536000, immutable" }); res.end(buf); };
  const parseJson = (b) => { try { return JSON.parse(new TextDecoder().decode(b)); } catch { throw HTTPError(400, "That request is not valid JSON."); } };
  const rateLimit = (ip, max = 60) => { const t = Math.floor(now() / 60000); const k = ip + "|" + t; const v = (ipHits.get(k) ?? 0) + 1; ipHits.set(k, v); if (ipHits.size > 50000) ipHits.clear(); if (v > max) throw HTTPError(429, "Too many requests. Try again in a minute."); };

  async function verifyCertForTip(cert, at) {
    const tipId = cert?.body?.tip_id; if (typeof tipId !== "string") throw HTTPError(401, "Missing certificate.");
    let pub; try { pub = await identity(tipId); } catch { throw HTTPError(401, "This TIP-ID could not be checked right now."); }
    const v = await verifyDeviceCert(cert, pub, at);
    if (!v.ok) throw HTTPError(401, "Device certificate refused: " + v.why + ".");
    return v;
  }

  async function authenticate(req, path, body) {
    const h = req.headers;
    if (h["x-tip-vault-service"] === "audit") {
      if (!auditPub) throw HTTPError(401, "Service access is not configured.");
      const r = await verifyRequestSig({ method: req.method, path, body, headers: h, devicePub: auditPub, now: now() });
      if (!r.ok) throw HTTPError(401, "Service signature refused: " + r.why + ".");
      useNonce(r.nonce, r.ts);
      return { service: true };
    }
    if (!h["x-tip-vault-cert"]) throw HTTPError(401, "Sign in to your vault first.");
    let cert; try { cert = parseCertHeader(h["x-tip-vault-cert"]); } catch { throw HTTPError(401, "Unreadable certificate."); }
    const v = await verifyCertForTip(cert, now());
    const r = await verifyRequestSig({ method: req.method, path, body, headers: h, devicePub: v.devicePub, now: now() });
    if (!r.ok) throw HTTPError(401, "Request refused: " + r.why + ".");
    useNonce(r.nonce, r.ts);
    return { tipId: v.tipId, devicePub: v.devicePub, cert };
  }
  function useNonce(n, ts) {
    const t = now(); if (nonces.size > 200000) for (const [k, e] of nonces) if (e < t) nonces.delete(k);
    if (nonces.has(n)) throw HTTPError(401, "This request was already used.");
    nonces.set(n, ts + 10 * 60 * 1000);
  }

  const isOwner = (a, m) => a.tipId && m.owner === a.tipId;
  const isGrantee = (a, m) => a.tipId && (m.grants ?? []).some((g) => g.grant.body.to_tip_id === a.tipId);
  function mustRead(a, m) { if (!(a.service || isOwner(a, m) || isGrantee(a, m))) throw HTTPError(404, "No such file."); }
  async function loadMeta(id) { const m = await store.getMeta(id); if (!m || m.state === "purged") throw HTTPError(404, "No such file."); return m; }
  const segSize = (m) => m.header.seg;
  const expectedLen = (m, i) => { if (i < m.n - 1) return segSize(m) + TAG; return m.stored_len - (segSize(m) + TAG) * (m.n - 1); };

  // A signed statement from an owner or grantee carries the device certificate that signed it.
  async function checkSigned(kind, s, cert, at) {
    const v = await verifyCertForTip(cert, at);
    const ok = { receipt: RECEIPT, grant: GRANT, header: HDR, library: LIB, tombstone: TOMB }[kind].verify(s, v.devicePub);
    if (!ok) throw HTTPError(400, `The ${kind} signature does not verify.`);
    return v;
  }

  // ---------- routes
  async function route(req, res) {
    const url = new URL(req.url, "http://x"); const path = url.pathname; const m = req.method;
    const seg = path.split("/").filter(Boolean); // ["v1","vault",...]
    if (seg[0] !== "v1" || seg[1] !== "vault") throw HTTPError(404, "Not found.");
    const ip = req.socket.remoteAddress ?? "";

    if (m === "GET" && seg[2] === "health" && seg.length === 3) return json(res, 200, { ok: true, version: VERSION, place_id: cfg.placeId, region: cfg.region, domain: cfg.domain, brake: brake.state() });

    // Encrypted account record: readable without sign-in so a person who lost every device
    // can recover with the code alone. It contains only wrapped keys.
    if (m === "GET" && seg[2] === "account" && seg.length === 4) {
      rateLimit(ip, 30);
      const rec = await store.getAccount(decodeURIComponent(seg[3]));
      return rec ? json(res, 200, { record: rec }) : json(res, 404, { error: "No vault for this TIP-ID here." });
    }

    const isSegPut = m === "PUT" && seg[2] === "objects" && seg[4] === "segments";
    const limit = isSegPut ? SEG_LARGE + TAG : seg[4] === "thumb" ? 65536 + 64 : 2 * 2 ** 20;
    const body = m === "GET" ? new Uint8Array(0) : await readBody(req, limit);
    const a = await authenticate(req, path + url.search, body);
    rateLimit((a.tipId ?? "svc") + "|" + ip, a.service ? 100000 : 600);

    if (m === "PUT" && seg[2] === "account" && seg.length === 3) {
      const { record } = parseJson(body);
      if (!record || typeof record.tip_id !== "string" || !Array.isArray(record.wraps)) throw HTTPError(400, "Bad account record.");
      if (!a.service && record.tip_id !== a.tipId) throw HTTPError(403, "You can only store your own account record.");
      const prev = await store.getAccount(record.tip_id);
      if (prev && (record.epoch ?? 0) < (prev.epoch ?? 0)) throw HTTPError(409, "A newer account record is already stored.");
      await store.putAccount(record.tip_id, record);
      return json(res, 200, { ok: true });
    }

    if (m === "POST" && seg[2] === "objects" && seg.length === 3) {
      const b = parseJson(body);
      const { object_id: id, header, record, slot, n, stored_len, places } = b;
      if (!a.service && brake.engaged) { res.setHeader("retry-after", "60"); throw HTTPError(503, "This place is busy. Your upload will retry by itself."); }
      if (typeof id !== "string") throw HTTPError(400, "Missing object id.");
      if (await store.getTombstone(id)) throw HTTPError(410, "This file was deleted.");
      if (!header || await objectId(header) !== id) throw HTTPError(400, "The object id does not match the header.");
      if (!Number.isSafeInteger(slot) || slot < 0 || slot > 7) throw HTTPError(400, "Bad place slot.");
      const stride = header.seg + TAG;
      if (![SEG_SMALL, SEG_LARGE].includes(header.seg) || !Number.isSafeInteger(n) || n < 1 || !Number.isSafeInteger(stored_len) || stored_len - stride * (n - 1) < TAG + 1 || stored_len > stride * n) throw HTTPError(400, "Bad size.");
      const owner = a.service ? b.owner : a.tipId;
      if (typeof owner !== "string") throw HTTPError(400, "Missing owner.");
      const existing = await store.getMeta(id);
      if (existing && existing.state === "stored") return json(res, 200, { ok: true, state: "stored" });
      if (existing && existing.owner !== owner) throw HTTPError(409, "This object id is taken.");
      if (!a.service) {
        const metas = (await Promise.all((await store.listObjects()).map((x) => store.getMeta(x)))).filter(Boolean);
        const used = await store.usedBytes(a.tipId, metas);
        if (used + stored_len > quotaBytes) throw HTTPError(413, "This would go over your storage allowance.");
        const open = metas.filter((x) => x.owner === a.tipId && x.state === "uploading" && x.expires_at > now()).length;
        if (open >= maxConcurrent) throw HTTPError(429, `You can upload ${maxConcurrent} files at a time. Wait for one to finish.`);
      }
      await store.putMeta(id, { id, owner, header, header_hash: await headerHash(header), header_counter: b.header_counter ?? 0, header_update: b.header_update ?? null, record, slot, n, stored_len, places: Array.isArray(places) ? places.slice(0, 16) : [], grants: Array.isArray(b.grants) ? b.grants : [], state: "uploading", created_at: now(), expires_at: now() + uploadTtlMs });
      return json(res, 201, { ok: true, state: "uploading" });
    }

    if (seg[2] === "objects" && seg[3]) {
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
        if (![12 + 16384 + 16, 12 + 65536 + 16].includes(body.length)) throw HTTPError(400, "Bad thumbnail size.");
        await store.putThumb(id, body); return json(res, 200, { ok: true });
      }
      if (m === "POST" && seg[4] === "complete") {
        const mt = await loadMeta(id); const b = parseJson(body);
        if (!(a.service || isOwner(a, mt))) throw HTTPError(403, "Not yours.");
        if (mt.state === "stored") return json(res, 200, { ok: true, state: "stored" });
        // The owner's receipt, signed by the device key the owner's TIP-ID certified.
        const ownerCert = a.service ? b.owner_cert : a.cert;
        const rv = await checkSigned("receipt", b.receipt, ownerCert, a.service ? b.receipt?.body?.created_at : now());
        const rb = b.receipt.body;
        if (rb.object_id !== id || rb.owner !== mt.owner || rv.tipId !== mt.owner || rb.core_hash !== b64(await coreHash(mt.header)) || rb.stored_len !== mt.stored_len || rb.n !== mt.n || rb.record_hash !== b64(await sha256(canon(mt.record)))) throw HTTPError(400, "The receipt does not match this file.");
        if (typeof b.place_root !== "string" || unb64(b.place_root).length !== 32) throw HTTPError(400, "Bad root.");
        const lb = createLeafBuilder();
        for (let i = 0; i < mt.n; i++) { const s = await store.getSegment(id, i); if (!s) throw HTTPError(409, `Segment ${i} is missing.`); await lb.push(s); }
        const leaves = await lb.finish();
        if (b64(await rootOf(await levelsFromLeaves(leaves))) !== b.place_root) throw HTTPError(422, "The stored bytes do not match the expected root.");
        await store.putLeaves(id, concat(...leaves));
        Object.assign(mt, { receipt: b.receipt, owner_cert: ownerCert, place_root: b.place_root, state: "stored", stored_at: now() }); delete mt.expires_at;
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true, state: "stored" });
      }
      if (m === "GET" && seg.length === 4) {
        const mt = await loadMeta(id); mustRead(a, mt);
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        const grants = a.service || isOwner(a, mt) ? mt.grants : mt.grants.filter((g) => g.grant.body.to_tip_id === a.tipId);
        return json(res, 200, { object_id: id, owner: mt.owner, header: mt.header, header_counter: mt.header_counter, header_update: mt.header_update, receipt: mt.receipt, owner_cert: mt.owner_cert, record: mt.record, slot: mt.slot, n: mt.n, stored_len: mt.stored_len, place_root: mt.place_root, places: mt.places, grants, state: mt.state, created_at: mt.created_at, has_thumb: !!(await store.getThumb(id)), legal_hold: !!mt.legal_hold, purge_after: mt.purge_after ?? null });
      }
      if (m === "GET" && seg[4] === "segments" && seg.length === 6) {
        const mt = await loadMeta(id); mustRead(a, mt);
        if (mt.state !== "stored" && !a.service) throw HTTPError(409, "This file is not ready yet.");
        if (mt.state === "deleted" && !a.service) throw HTTPError(410, "This file was deleted.");
        const s = await store.getSegment(id, Number(seg[5])); if (!s) throw HTTPError(404, "No such segment.");
        return bytes(res, s);
      }
      if (m === "GET" && seg[4] === "thumb") {
        const mt = await loadMeta(id); mustRead(a, mt);
        const t = await store.getThumb(id); if (!t) throw HTTPError(404, "No thumbnail."); return bytes(res, t);
      }
      if (m === "PUT" && seg[4] === "header") {
        const mt = await loadMeta(id); const b = parseJson(body);
        const cert = a.service ? b.cert : a.cert;
        const v = await checkSigned("header", b.update, cert, a.service ? b.update?.body?.at : now());
        const u = b.update.body, h = b.header;
        if (u.object_id !== id || coreCanon(h) !== coreCanon(mt.header)) throw HTTPError(400, "The fixed part of the header cannot change.");
        if (u.header_hash !== await headerHash(h)) throw HTTPError(400, "Header hash mismatch.");
        if (u.counter <= mt.header_counter) return json(res, 200, { ok: true, state: "already newer" });
        if (u.counter !== mt.header_counter + 1 && !a.service) throw HTTPError(409, "Header changed meanwhile. Reload and try again.");
        if (u.prev_header_hash !== mt.header_hash && !a.service) throw HTTPError(409, "Header changed meanwhile. Reload and try again.");
        if (v.tipId !== mt.owner) {
          // A grantee may only swap its own X-Wing lock for one symmetric lock of its own.
          const mine = new Set(mt.grants.filter((g) => g.grant.body.to_tip_id === v.tipId).map((g) => g.grant.body.to_kid));
          const before = new Map(mt.header.stanzas.map((s) => [s.kid, canon(s)])), after = new Map(h.stanzas.map((s) => [s.kid, canon(s)]));
          const removed = [...before.keys()].filter((k) => !after.has(k)), added = [...after.keys()].filter((k) => !before.has(k));
          const changed = [...after.keys()].filter((k) => before.has(k) && before.get(k) !== after.get(k));
          if (!mine.size || changed.length || removed.some((k) => !mine.has(k)) || added.length > 1 || added.some((k) => !k.startsWith("sym:"))) throw HTTPError(403, "You can only replace your own lock.");
          if (added.length) for (const g of mt.grants) if (g.grant.body.to_tip_id === v.tipId) g.rewrapped_kid = added[0];
        }
        mt.header = h; mt.header_hash = u.header_hash; mt.header_counter = u.counter; mt.header_update = { update: b.update, cert };
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true, header_counter: mt.header_counter });
      }
      if (m === "POST" && seg[4] === "grants") {
        const mt = await loadMeta(id); const b = parseJson(body);
        const cert = a.service ? b.cert : a.cert;
        const v = await checkSigned("grant", b.grant, cert, a.service ? b.grant?.body?.issued_at : now());
        if (v.tipId !== mt.owner || b.grant.body.object_id !== id) throw HTTPError(403, "Only the owner can share this file.");
        if (!mt.grants.some((g) => g.grant.sig === b.grant.sig)) mt.grants = mt.grants.filter((g) => g.grant.body.to_tip_id !== b.grant.body.to_tip_id).concat([{ grant: b.grant, cert }]);
        await store.putMeta(id, mt);
        return json(res, 200, { ok: true });
      }
      if (m === "DELETE" && seg[4] === "grants" && seg[5]) {
        const mt = await loadMeta(id); if (!isOwner(a, mt) && !a.service) throw HTTPError(403, "Only the owner can remove access.");
        const who = decodeURIComponent(seg[5]); mt.grants = mt.grants.filter((g) => g.grant.body.to_tip_id !== who);
        await store.putMeta(id, mt); return json(res, 200, { ok: true });
      }
      if (m === "DELETE" && seg.length === 4) {
        const mt = await store.getMeta(id); const b = parseJson(body);
        const cert = a.service ? b.cert : a.cert;
        const v = await checkSigned("tombstone", b.tombstone, cert, a.service ? b.tombstone?.body?.at : now());
        const t = b.tombstone.body;
        if (t.object_id !== id || (mt && t.owner !== mt.owner) || t.owner !== v.tipId) throw HTTPError(403, "Only the owner can delete this file.");
        await store.putTombstone(id, { tombstone: b.tombstone, cert, at: now() });
        if (mt) { mt.state = "deleted"; mt.purge_after = Math.max(mt.purge_after ?? 0, (t.at ?? now()) + purgeDelayMs); await store.putMeta(id, mt); }
        return json(res, 200, { ok: true, purge_after: mt?.purge_after ?? null });
      }
    }

    if (m === "GET" && seg[2] === "library" && seg.length === 3) {
      if (!a.tipId) throw HTTPError(403, "Owners only.");
      const ids = await store.listObjects(); const out = [];
      for (const x of ids) { const mt = await store.getMeta(x); if (mt && mt.owner === a.tipId && mt.state !== "purged") out.push({ object_id: x, header_hash: mt.header_hash, state: mt.state, stored_len: mt.stored_len, created_at: mt.created_at, record: mt.record, slot: mt.slot, places: mt.places, has_thumb: !!(await store.getThumb(x)), deleted: mt.state === "deleted" }); }
      const acct = await store.getAccount(a.tipId);
      const shared = [];
      for (const x of ids) { const mt = await store.getMeta(x); if (mt && mt.state === "stored" && mt.grants.some((g) => g.grant.body.to_tip_id === a.tipId)) shared.push({ object_id: x, owner: mt.owner, header_hash: mt.header_hash, record: mt.record, stored_len: mt.stored_len }); }
      return json(res, 200, { objects: out, shared_with_me: shared, library_state: acct?.library_state ?? null });
    }
    if (m === "PUT" && seg[2] === "library" && seg.length === 3) {
      const b = parseJson(body); const cert = a.service ? b.cert : a.cert;
      const v = await checkSigned("library", b.state, cert, a.service ? b.state?.body?.at : now());
      const acct = await store.getAccount(v.tipId); if (!acct) throw HTTPError(404, "Set up your vault first.");
      if (acct.library_state && b.state.body.counter <= acct.library_state.state.body.counter) return json(res, 200, { ok: true, state: "already newer" });
      acct.library_state = { state: b.state, cert }; await store.putAccount(v.tipId, acct);
      return json(res, 200, { ok: true });
    }

    if (m === "GET" && seg[2] === "audit" && seg[3]) {
      if (!a.service) throw HTTPError(403, "Audit service only.");
      const id = seg[3]; const mt = await loadMeta(id);
      if (mt.state !== "stored" && mt.state !== "deleted") throw HTTPError(409, "Not stored.");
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

    if (m === "POST" && seg[2] === "admin" && seg[3] === "hold") {
      throw HTTPError(404, "Not found.");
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
    res.setHeader("access-control-allow-headers", "content-type, x-tip-vault-cert, x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig");
    res.setHeader("access-control-allow-methods", "GET, PUT, POST, DELETE, OPTIONS");
    if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
    try {
      if (req.url.startsWith("/v1/vault/admin/")) return await adminRoute(req, res);
      await route(req, res);
    } catch (e) {
      const status = e.status ?? 500;
      if (status === 500 && !cfg.quiet) console.error("[vault]", e);
      if (!res.headersSent) json(res, status, { error: status === 500 ? "Something went wrong on this place. Try again." : e.message });
    }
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
