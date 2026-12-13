// TIP Vault audit service ("coordinator"). It copies files between places, signs each copy's
// audit root, audits every copy, and repairs lost copies inside the owner's chosen regions.
// It never holds a file key: owners give it only the per-place seal keys, wrapped to its own
// X-Wing key. Reads never go through it, and any single place restores without it.
import http from "node:http";
import { mkdir, readFile, writeFile, rename, readdir } from "node:fs/promises";
import { join } from "node:path";
import { createClient, unwrapSealKeysForAudit } from "../lib/client.js";
import { placeSealer } from "../lib/format.js";
import { createLeafBuilder, levelsFromLeaves, rootOf, challenge, verify as verifyBlock } from "../lib/merkle.js";
import { placeRoot as PLACE, tombstone as TOMB, receipt as RECEIPT, grant as GRANT, headerUpdate as HDR } from "../lib/signed.js";
import { verifyDeviceCert } from "../lib/keys.js";
import { parseCertHeader, verifyRequestSig, MAX_SKEW_MS } from "../lib/request.js";
import { b64, unb64, randomBytes, concat } from "../lib/util.js";

export const STATES = ["healthy", "late", "suspect", "lost"];
const HTTPError = (status, message) => Object.assign(new Error(message), { status });

export async function createCoordinator(cfg) {
  const dir = cfg.dataDir; await mkdir(join(dir, "objects"), { recursive: true });
  const places = new Map(cfg.places.map((p) => [p.id, p]));
  const svc = createClient({ tipId: "service", deviceSk: cfg.sigSk, cert: null, service: true, timeoutMs: cfg.placeTimeoutMs ?? 60000 });
  const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;
  const auditBlocks = cfg.auditBlocks ?? 32;
  const now = cfg.now ?? (() => Date.now());
  const log = cfg.log ?? (() => {});
  const maxWant = cfg.maxWant ?? 3;
  const identityAt = cfg.identity.at ?? ((t) => cfg.identity(t));
  const keyAt = async (tipId, at) => identityAt(tipId, at);

  const file = (id) => join(dir, "objects", id.replace(/[^A-Za-z0-9_-]/g, "") + ".json");
  async function load(id) { try { return JSON.parse(await readFile(file(id), "utf8")); } catch { return null; } }
  async function save(o) { const f = file(o.object_id); await writeFile(f + ".tmp", JSON.stringify(o)); await rename(f + ".tmp", f); }
  async function all() { return (await readdir(join(dir, "objects"))).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5)); }

  // ---------- placement
  function choosePlaces(o, count) {
    const used = new Set(o.copies.map((c) => c.place_id));
    const regions = new Set(o.copies.filter((c) => c.state !== "lost").map((c) => places.get(c.place_id)?.region));
    const domains = new Set(o.copies.filter((c) => c.state !== "lost").map((c) => places.get(c.place_id)?.domain));
    const ok = [...places.values()].filter((p) => !used.has(p.id) && p.accepting !== false && (!o.residency || o.residency.includes(p.region)));
    // Prefer a new domain first, then a new region, then anything allowed.
    ok.sort((a, b) => (domains.has(a.domain) - domains.has(b.domain)) || (regions.has(a.region) - regions.has(b.region)) || a.id.localeCompare(b.id));
    const out = [];
    for (const p of ok) { if (out.length >= count) break; out.push(p); domains.add(p.domain); regions.add(p.region); }
    return out;
  }
  const nextSlot = (o) => { const s = new Set(o.copies.map((c) => c.slot)); for (let i = 0; i < 8; i++) if (!s.has(i)) return i; throw new Error("no free slot"); };

  // ---------- copy one place's bytes to another, resealed for the new slot
  async function copy(o, from, to, slot) {
    const src = places.get(from.place_id), dst = places.get(to.id);
    const mt = await svc.meta(src, o.object_id);
    if (mt.state === "deleted") { await learnDeletion(o, src); throw HTTPError(410, "deleted"); }
    if (mt.receipt?.body?.unsealed_root !== o.unsealed_root) throw HTTPError(409, "source copy carries another receipt");
    const keys = o.sealKeys;
    const unseal = await placeSealer(unb64(keys[from.slot])), seal = await placeSealer(unb64(keys[slot]));
    // The destination checks the owner's own signatures on all of this (receipt, header
    // change, grants, own locks), so a bad source cannot pass on a forged header or grant.
    await svc.call(dst, "POST", "/v1/vault/objects", { object_id: o.object_id, header: mt.header, header_counter: mt.header_counter, header_update: mt.header_update, receipt: mt.receipt, owner_cert: mt.owner_cert, record: mt.record, slot, n: mt.n, stored_len: mt.stored_len, places: mt.places, grants: mt.grants }).catch(async (e) => { if (e.status === 410) await learnDeletion(o, dst); throw e; });
    const lb = createLeafBuilder(), unsealed = createLeafBuilder();
    for (let i = 0; i < mt.n; i++) {
      const stored = await svc.call(src, "GET", `/v1/vault/objects/${o.object_id}/segments/${i}`, null, { raw: true });
      const plain = await unseal(i, stored); await unsealed.push(plain);
      const resealed = await seal(i, plain);
      await lb.push(resealed);
      await svc.call(dst, "PUT", `/v1/vault/objects/${o.object_id}/segments/${i}`, resealed);
    }
    // Never finish a copy whose bytes are not the ones the owner signed for.
    if (b64(await rootOf(await levelsFromLeaves(await unsealed.finish()))) !== o.unsealed_root) throw HTTPError(409, "source bytes do not match the owner's receipt");
    if (mt.has_thumb) await svc.call(dst, "PUT", `/v1/vault/objects/${o.object_id}/thumb`, await svc.call(src, "GET", `/v1/vault/objects/${o.object_id}/thumb`, null, { raw: true }));
    const leaves = await lb.finish();
    const root = b64(await rootOf(await levelsFromLeaves(leaves)));
    await svc.call(dst, "POST", `/v1/vault/objects/${o.object_id}/complete`, { place_root: root });
    return { root, n_blocks: leaves.length };
  }

  // The audit service signs the root it computed itself for every copy.
  // It also unseals with the owner's seal key and checks the result against the root in the
  // owner's signed receipt, so wrong seal keys or wrong bytes are caught before any copy.
  async function measure(o, c) {
    const pl = places.get(c.place_id); const mt = await svc.meta(pl, o.object_id);
    const unseal = await placeSealer(unb64(o.sealKeys[c.slot]));
    const lb = createLeafBuilder(), plain = createLeafBuilder();
    for (let i = 0; i < mt.n; i++) { const st = await svc.call(pl, "GET", `/v1/vault/objects/${o.object_id}/segments/${i}`, null, { raw: true }); await lb.push(st); await plain.push(await unseal(i, st)); }
    const leaves = await lb.finish();
    if (b64(await rootOf(await levelsFromLeaves(await plain.finish()))) !== o.unsealed_root) throw HTTPError(400, "The seal keys or the stored bytes do not match the owner's receipt.");
    return { root: b64(await rootOf(await levelsFromLeaves(leaves))), n_blocks: leaves.length };
  }
  function signRoot(o, c) {
    return PLACE.sign({ t: "tip-vault-place", v: 1, object_id: o.object_id, place_id: c.place_id, slot: c.slot, root: c.root, n_blocks: c.n_blocks, at: now() }, cfg.sigSk);
  }

  // ---------- register a new file: owner tells us where the first copy is
  // Only the owner of the first copy can register it, and only with seal keys that turn
  // that copy back into exactly the bytes the owner's signed receipt names (review H3).
  async function register({ owner, object_id, primary, residency, want = 3, seal_keys }) {
    const existing = await load(object_id);
    if (existing) { if (existing.owner !== owner) throw HTTPError(404, "Unknown file."); return existing; }
    const pl = places.get(primary?.place_id); if (!pl) throw HTTPError(400, "Unknown place.");
    if (!Number.isSafeInteger(primary.slot) || primary.slot < 0 || primary.slot > 7) throw HTTPError(400, "Bad slot.");
    if (residency != null && (!Array.isArray(residency) || residency.length > 16 || residency.some((r) => typeof r !== "string"))) throw HTTPError(400, "Bad residency.");
    const mt = await svc.meta(pl, object_id);
    if (mt.owner !== owner || mt.state !== "stored" || mt.slot !== primary.slot) throw HTTPError(403, "You can only protect your own stored files.");
    const rc = mt.receipt; const cv = await verifyDeviceCert(mt.owner_cert, await keyAt(owner, rc?.body?.created_at), rc?.body?.created_at);
    if (!cv.ok || cv.tipId !== owner || !RECEIPT.verify(rc, cv.devicePub) || rc.body.owner !== owner || rc.body.object_id !== object_id) throw HTTPError(400, "The owner's receipt does not verify.");
    const sealKeys = await unwrapSealKeysForAudit(seal_keys, cfg.kemSk);
    const w = Math.min(Math.max(1, Number.isSafeInteger(want) ? want : 3), maxWant);
    const o = { object_id, owner, residency: residency ?? null, want: w, sealKeys, unsealed_root: rc.body.unsealed_root, stored_at: rc.body.created_at, copies: [], tombstoned: false, created_at: now(), events: [] };
    const first = { place_id: primary.place_id, slot: primary.slot, state: "healthy", misses: 0 };
    Object.assign(first, await measure(o, first)); first.signed = signRoot(o, first); first.last_ok = now();
    o.copies.push(first);
    await save(o);
    await fill(o);
    return o;
  }

  async function fill(o) {
    if (o.tombstoned) return o;
    const live = o.copies.filter((c) => c.state !== "lost");
    const need = o.want - live.length; if (need <= 0) return o;
    const source = live.find((c) => c.state === "healthy") ?? live[0];
    if (!source) { o.events.push({ at: now(), what: "no healthy copy left to repair from" }); await save(o); return o; }
    for (const dst of choosePlaces(o, need)) {
      let slot;
      try { slot = nextSlot(o); } catch { o.events.push({ at: now(), what: "every copy slot is used; no more repairs for this file" }); break; }
      try {
        const r = await copy(o, source, dst, slot);
        const c = { place_id: dst.id, slot, state: "healthy", misses: 0, last_ok: now(), ...r }; c.signed = signRoot(o, c);
        o.copies.push(c); o.events.push({ at: now(), what: `copied to ${dst.id}` });
      } catch (e) {
        if (e.status === 410 && o.tombstoned) { o.events.push({ at: now(), what: "deleted by owner, repair stopped" }); await save(o); break; }
        o.events.push({ at: now(), what: `copy to ${dst.id} failed: ${e.message}` });
      }
      await save(o);
    }
    return o;
  }

  // ---------- audits
  async function auditOne(o, c, seed) {
    const pl = places.get(c.place_id);
    const idx = await challenge(c.n_blocks, auditBlocks, seed);
    try {
      const r = await svc.call(pl, "GET", `/v1/vault/audit/${o.object_id}?idx=${idx.join(",")}`);
      if (r.n_blocks !== c.n_blocks) return { ok: false, why: "block count changed" };
      for (const a of r.answers) {
        if (!idx.includes(a.i)) return { ok: false, why: "unasked block" };
        const good = await verifyBlock(unb64(c.root), c.n_blocks, a.i, unb64(a.block), a.path.map((p) => ({ left: p.left, h: unb64(p.h) })));
        if (!good) return { ok: false, why: `block ${a.i} does not match` };
      }
      if (r.answers.length !== idx.length) return { ok: false, why: "missing answers" };
      return { ok: true };
    } catch (e) {
      if (e.status === 410 && (await learnDeletion(o, pl))) return { ok: false, why: "deleted", deleted: true };
      return { ok: false, why: e.status === 404 ? "place no longer has the file" : e.status === 410 ? "place says deleted without the owner's signature" : `unreachable (${e.message})`, gone: e.status === 404 };
    }
  }

  // A place that holds a deletion answers audits with the owner's signed tombstone. Check it,
  // stop repair for good, and pass the tombstone to every other copy (review H4).
  async function learnDeletion(o, pl) {
    let t;
    try { t = await svc.call(pl, "GET", `/v1/vault/audit/${o.object_id}?idx=0`, null, { okStatuses: [410] }); } catch { return false; }
    try { await applyTombstone(o, t.tombstone, t.cert); return true; } catch { return false; }
  }
  // A statement is believed only if it is dated inside the file's life: after the owner's
  // receipt and not in the future (security review round 2, H2).
  const inLife = (o, at) => Number.isSafeInteger(at) && at >= (o.stored_at ?? 0) && at <= now() + MAX_SKEW_MS;
  async function checkTombstone(o, tombstone, cert) {
    const at = tombstone?.body?.at;
    if (!inLife(o, at)) throw HTTPError(403, "Tombstone refused.");
    const v = await verifyDeviceCert(cert, await keyAt(o.owner, at), at);
    if (!v.ok || v.tipId !== o.owner || !TOMB.verify(tombstone, v.devicePub) || tombstone.body.owner !== o.owner || tombstone.body.object_id !== o.object_id) throw HTTPError(403, "Tombstone refused.");
  }
  async function applyTombstone(o, tombstone, cert) {
    await checkTombstone(o, tombstone, cert);
    if (!o.tombstoned) { o.tombstoned = true; o.tombstone = { tombstone, cert }; o.events.push({ at: now(), what: "tombstone received" }); }
    return pushTombstone(o, o.copies.map((c) => c.place_id));
  }
  // Places that could not be reached stay on a list and get the tombstone on every later pass,
  // until each one confirms (security review round 2, M3).
  async function pushTombstone(o, ids) {
    const { tombstone, cert } = o.tombstone; const out = [];
    for (const id of ids) out.push(await svc.call(places.get(id), "DELETE", `/v1/vault/objects/${o.object_id}`, { tombstone, cert }).then(() => ({ place_id: id, ok: true }), (e) => ({ place_id: id, ok: e.status === 404, error: e.message })));
    o.tombstone_pending = out.filter((r) => !r.ok).map((r) => r.place_id);
    await save(o);
    return out;
  }

  async function auditAll({ seedPrefix = b64(randomBytes(16)) } = {}) {
    const report = [];
    for (const id of await all()) {
      let o = await load(id); if (!o) continue;
      if (o.tombstoned) { if (o.tombstone && o.tombstone_pending?.length) await pushTombstone(o, o.tombstone_pending); continue; }
      for (const c of o.copies.filter((x) => x.state !== "lost")) {
        const r = await auditOne(o, c, seedPrefix + "|" + id + "|" + c.place_id);
        if (r.deleted) { o = await load(id); break; }
        if (r.ok) { c.state = "healthy"; c.misses = 0; c.last_ok = now(); }
        else {
          c.misses++; c.last_why = r.why;
          const age = now() - (c.last_ok ?? 0);
          c.state = r.gone || c.misses >= 3 ? "lost" : (c.misses >= 2 || age > 72 * 3600e3) ? "suspect" : "late";
          o.events.push({ at: now(), what: `${c.place_id} ${c.state}: ${r.why}` });
        }
        report.push({ object_id: id, place_id: c.place_id, state: c.state, why: r.why });
      }
      await save(o);
      if (!o.tombstoned && o.copies.filter((c) => c.state !== "lost").length < o.want) await fill(o);
    }
    return report;
  }

  // ---------- deletion: the owner's signed tombstone goes to every place, and repair stops
  async function deleteObject({ object_id, tombstone, cert }) {
    const o = await load(object_id); if (!o) throw HTTPError(404, "Unknown file.");
    return applyTombstone(o, tombstone, cert);
  }

  // Keep headers and grants in step: push the newest owner-signed header to lagging places.
  // Only statements whose signatures check out, and that are dated inside the file's life, are
  // compared, so one bad place cannot shadow a real removal or header change (round 2, M7).
  async function grantOk(o, g) {
    try {
      const b = g?.grant?.body; if (!b || b.object_id !== o.object_id || b.owner !== o.owner || !["read", "none"].includes(b.perms) || !inLife(o, b.issued_at)) return false;
      const v = await verifyDeviceCert(g.cert, await keyAt(o.owner, b.issued_at), b.issued_at);
      return v.ok && v.tipId === o.owner && GRANT.verify(g.grant, v.devicePub);
    } catch { return false; }
  }
  async function headerOk(o, m) {
    try {
      const hu = m.header_update; const b = hu?.update?.body;
      if (!b || b.object_id !== o.object_id || b.counter !== m.header_counter || !inLife(o, b.at)) return false;
      const v = await verifyDeviceCert(hu.cert, await keyAt(o.owner, b.at), b.at);
      return v.ok && v.tipId === o.owner && HDR.verify(hu.update, v.devicePub);
    } catch { return false; }
  }
  async function reconcile(id) {
    const o = await load(id); if (!o || o.tombstoned) return;
    const metas = [];
    for (const c of o.copies.filter((x) => x.state !== "lost")) { try { metas.push({ c, m: await svc.meta(places.get(c.place_id), id) }); } catch {} }
    let newest = null;
    for (const x of metas) if (x.m.header_counter > (newest?.m.header_counter ?? 0) && (await headerOk(o, x.m))) newest = x;
    for (const { c, m } of metas) {
      if (newest && m.header_counter < newest.m.header_counter) await svc.call(places.get(c.place_id), "PUT", `/v1/vault/objects/${id}/header`, { header: newest.m.header, update: newest.m.header_update.update, cert: newest.m.header_update.cert }).catch(() => {});
    }
    const newestBy = new Map();
    for (const { m } of metas) for (const g of Array.isArray(m.grants) ? m.grants : []) {
      if (!(await grantOk(o, g))) continue;
      const k = g.grant.body.to_tip_id; const cur = newestBy.get(k);
      if (!cur || g.grant.body.issued_at > cur.grant.body.issued_at) newestBy.set(k, g);
    }
    for (const { c, m } of metas) {
      const pl = places.get(c.place_id); const here = Array.isArray(m.grants) ? m.grants : [];
      for (const g of newestBy.values()) {
        const same = here.find((x) => x?.grant?.sig === g.grant.sig);
        if (!same) await svc.call(pl, "POST", `/v1/vault/objects/${id}/grants`, { grant: g.grant, cert: g.cert }).catch(() => {});
        if (g.grant.body.perms === "read") {
          const lock = metas.map((x) => (Array.isArray(x.m.grants) ? x.m.grants : []).find((y) => y?.grant?.sig === g.grant.sig && y.self_lock)?.self_lock).find(Boolean);
          if (lock && !same?.self_lock) await svc.call(pl, "POST", `/v1/vault/objects/${id}/self-lock`, { lock: lock.lock, cert: lock.cert }).catch(() => {});
        }
      }
    }
  }

  // ---------- HTTP API (owner-facing)
  const readBody = (req) => new Promise((res, rej) => { const ch = []; let n = 0; req.on("data", (c) => { n += c.length; if (n > 1 << 20) { rej(HTTPError(413, "too large")); req.destroy(); } else ch.push(c); }); req.on("end", () => res(new Uint8Array(Buffer.concat(ch)))); req.on("error", rej); });
  const hits = new Map();
  function rateLimit(key, max) { const k = key + "|" + Math.floor(now() / 60000); const v = (hits.get(k) ?? 0) + 1; hits.set(k, v); if (hits.size > 50000) hits.clear(); if (v > max) throw HTTPError(429, "Too many requests. Try again in a minute."); }
  async function ownerAuth(req, path, body) {
    let cert; try { cert = parseCertHeader(req.headers["x-tip-vault-cert"] ?? ""); } catch { throw HTTPError(401, "Unreadable certificate."); }
    if (!TIP_ID_RE.test(cert?.body?.tip_id ?? "")) throw HTTPError(401, "Missing certificate.");
    const v = await verifyDeviceCert(cert, await cfg.identity(cert.body.tip_id), now()); if (!v.ok) throw HTTPError(401, v.why);
    const r = await verifyRequestSig({ method: req.method, path, body, headers: req.headers, devicePub: v.devicePub, aud: "audit", now: now() }); if (!r.ok) throw HTTPError(401, r.why);
    const t = now(); if (nonces.size > 100000) for (const [k, e] of nonces) if (e < t) nonces.delete(k);
    if (nonces.has(r.nonce)) throw HTTPError(401, "This request was already used."); nonces.set(r.nonce, t + 2 * MAX_SKEW_MS);
    return v;
  }
  const nonces = new Map();
  const server = http.createServer(async (req, res) => {
    const send = (s, o) => { res.writeHead(s, { "content-type": "application/json", "access-control-allow-origin": cfg.corsOrigin ?? "*" }); res.end(JSON.stringify(o)); };
    if (req.method === "OPTIONS") { res.writeHead(204, { "access-control-allow-origin": cfg.corsOrigin ?? "*", "access-control-allow-headers": "content-type, x-tip-vault-cert, x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig, x-tip-vault-aud", "access-control-allow-methods": "GET, POST, OPTIONS" }); return res.end(); }
    try {
      const url = new URL(req.url, "http://x"); const seg = url.pathname.split("/").filter(Boolean);
      rateLimit(req.socket.remoteAddress ?? "", cfg.ipPerMinute ?? 600);
      if (req.method === "GET" && url.pathname === "/v1/coord/health") return send(200, { ok: true, places: [...places.values()].map((p) => ({ id: p.id, region: p.region, domain: p.domain, label: p.label })), kem_pub: b64(cfg.kemPub), sig_pub: b64(cfg.sigPub) });
      const body = req.method === "GET" ? new Uint8Array(0) : await readBody(req);
      const v = await ownerAuth(req, url.pathname + url.search, body);
      if (req.method === "POST" && url.pathname === "/v1/coord/objects") {
        const b = JSON.parse(new TextDecoder().decode(body));
        const o = await register({ ...b, owner: v.tipId });
        return send(200, summary(o));
      }
      if (req.method === "GET" && seg[1] === "coord" && seg[2] === "objects" && seg[3]) {
        const o = await load(seg[3]); if (!o || o.owner !== v.tipId) throw HTTPError(404, "Unknown file.");
        return send(200, summary(o));
      }
      if (req.method === "POST" && seg[2] === "objects" && seg[4] === "delete") {
        const b = JSON.parse(new TextDecoder().decode(body));
        return send(200, { results: await deleteObject({ object_id: seg[3], tombstone: b.tombstone, cert: parseCertHeader(req.headers["x-tip-vault-cert"]) }) });
      }
      throw HTTPError(404, "Not found.");
    } catch (e) { send(e.status ?? 500, { error: e.status ? e.message : "Audit service error." }); if (!e.status && !cfg.quiet) console.error(e); }
  });
  function summary(o) { return { object_id: o.object_id, tombstoned: o.tombstoned, want: o.want, residency: o.residency, copies: o.copies.map((c) => ({ place_id: c.place_id, region: places.get(c.place_id)?.region, domain: places.get(c.place_id)?.domain, state: c.state, last_ok: c.last_ok, signed_root: c.signed })), protected: protectedLabel(o) }; }
  function protectedLabel(o) {
    const live = o.copies.filter((c) => c.state === "healthy");
    const doms = new Set(live.map((c) => places.get(c.place_id)?.domain)), orgs = new Set(live.map((c) => places.get(c.place_id)?.org ?? places.get(c.place_id)?.domain));
    const regions = new Set(live.map((c) => places.get(c.place_id)?.region));
    if (live.length >= 3 && orgs.size >= 3 && regions.size >= 3) return "protected";
    if (live.length >= 3 && doms.size >= 2 && regions.size >= 3) return "kept-3-places";
    if (live.length >= 1) return "partial";
    return "at-risk";
  }
  await new Promise((r) => server.listen(cfg.port ?? 0, cfg.host ?? "127.0.0.1", r));
  let timer = null;
  if (cfg.auditEveryMs) { timer = setInterval(() => auditAll().catch((e) => log("audit error", e)), cfg.auditEveryMs); timer.unref?.(); }
  return { server, port: server.address().port, register, fill, auditAll, auditOne, deleteObject, applyTombstone, learnDeletion, reconcile, load, save, summary, choosePlaces, async close() { clearInterval(timer); await new Promise((r) => server.close(r)); } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { readFileSync } = await import("node:fs");
  const { createIdentityResolver } = await import("../server/identity.js");
  const env = process.env; const k = JSON.parse(readFileSync(env.VAULT_AUDIT_KEY_FILE, "utf8"));
  const places = JSON.parse(readFileSync(env.VAULT_PLACES_FILE, "utf8"));
  const c = await createCoordinator({ dataDir: env.VAULT_DATA_DIR ?? "./audit", places, sigSk: unb64(k.sig_sk), sigPub: unb64(k.sig_pub), kemSk: unb64(k.kem_sk), kemPub: unb64(k.kem_pub), identity: createIdentityResolver({ baseUrl: env.VAULT_IDENTITY_URL }), port: Number(env.VAULT_PORT ?? 7670), host: env.VAULT_HOST ?? "0.0.0.0", corsOrigin: env.VAULT_CORS_ORIGIN, auditEveryMs: Number(env.VAULT_AUDIT_EVERY_MS ?? 24 * 3600 * 1000), auditBlocks: Number(env.VAULT_AUDIT_BLOCKS ?? 32), log: (...a) => console.log("[vault audit]", ...a) });
  console.log(`[vault audit] listening on ${c.port}, ${places.length} places`);
}
