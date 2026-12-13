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
import { placeRoot as PLACE, tombstone as TOMB } from "../lib/signed.js";
import { verifyDeviceCert } from "../lib/keys.js";
import { parseCertHeader, verifyRequestSig } from "../lib/request.js";
import { b64, unb64, randomBytes, concat } from "../lib/util.js";

export const STATES = ["healthy", "late", "suspect", "lost"];
const HTTPError = (status, message) => Object.assign(new Error(message), { status });

export async function createCoordinator(cfg) {
  const dir = cfg.dataDir; await mkdir(join(dir, "objects"), { recursive: true });
  const places = new Map(cfg.places.map((p) => [p.id, p]));
  const svc = createClient({ tipId: "service", deviceSk: cfg.sigSk, cert: null, service: true });
  const auditBlocks = cfg.auditBlocks ?? 32;
  const now = cfg.now ?? (() => Date.now());
  const log = cfg.log ?? (() => {});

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
    if (mt.state === "deleted") throw HTTPError(410, "deleted");
    const keys = o.sealKeys;
    const unseal = await placeSealer(unb64(keys[from.slot])), seal = await placeSealer(unb64(keys[slot]));
    await svc.call(dst, "POST", "/v1/vault/objects", { object_id: o.object_id, owner: mt.owner, header: mt.header, header_counter: mt.header_counter, header_update: mt.header_update, record: mt.record, slot, n: mt.n, stored_len: mt.stored_len, places: mt.places, grants: mt.grants });
    const lb = createLeafBuilder();
    for (let i = 0; i < mt.n; i++) {
      const stored = await svc.call(src, "GET", `/v1/vault/objects/${o.object_id}/segments/${i}`, null, { raw: true });
      const resealed = await seal(i, await unseal(i, stored));
      await lb.push(resealed);
      await svc.call(dst, "PUT", `/v1/vault/objects/${o.object_id}/segments/${i}`, resealed);
    }
    if (mt.has_thumb) await svc.call(dst, "PUT", `/v1/vault/objects/${o.object_id}/thumb`, await svc.call(src, "GET", `/v1/vault/objects/${o.object_id}/thumb`, null, { raw: true }));
    const leaves = await lb.finish();
    const root = b64(await rootOf(await levelsFromLeaves(leaves)));
    await svc.call(dst, "POST", `/v1/vault/objects/${o.object_id}/complete`, { receipt: mt.receipt, owner_cert: mt.owner_cert, place_root: root });
    return { root, n_blocks: leaves.length };
  }

  // The audit service signs the root it computed itself for every copy.
  async function measure(o, c) {
    const pl = places.get(c.place_id); const mt = await svc.meta(pl, o.object_id);
    const lb = createLeafBuilder();
    for (let i = 0; i < mt.n; i++) await lb.push(await svc.call(pl, "GET", `/v1/vault/objects/${o.object_id}/segments/${i}`, null, { raw: true }));
    const leaves = await lb.finish();
    return { root: b64(await rootOf(await levelsFromLeaves(leaves))), n_blocks: leaves.length };
  }
  function signRoot(o, c) {
    return PLACE.sign({ t: "tip-vault-place", v: 1, object_id: o.object_id, place_id: c.place_id, slot: c.slot, root: c.root, n_blocks: c.n_blocks, at: now() }, cfg.sigSk);
  }

  // ---------- register a new file: owner tells us where the first copy is
  async function register({ owner, object_id, primary, residency, want = 3, seal_keys }) {
    if (await load(object_id)) return load(object_id);
    const sealKeys = await unwrapSealKeysForAudit(seal_keys, cfg.kemSk);
    const o = { object_id, owner, residency: residency ?? null, want, sealKeys, copies: [], tombstoned: false, created_at: now(), events: [] };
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
      const slot = nextSlot(o);
      try {
        const r = await copy(o, source, dst, slot);
        const c = { place_id: dst.id, slot, state: "healthy", misses: 0, last_ok: now(), ...r }; c.signed = signRoot(o, c);
        o.copies.push(c); o.events.push({ at: now(), what: `copied to ${dst.id}` });
      } catch (e) {
        if (e.status === 410) { o.tombstoned = true; o.events.push({ at: now(), what: "deleted by owner, repair stopped" }); break; }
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
    } catch (e) { return { ok: false, why: e.status === 404 ? "place no longer has the file" : e.status === 410 ? "deleted" : `unreachable (${e.message})`, gone: e.status === 404, deleted: e.status === 410 }; }
  }

  async function auditAll({ seedPrefix = b64(randomBytes(16)) } = {}) {
    const report = [];
    for (const id of await all()) {
      const o = await load(id); if (!o || o.tombstoned) continue;
      for (const c of o.copies.filter((x) => x.state !== "lost")) {
        const r = await auditOne(o, c, seedPrefix + "|" + id + "|" + c.place_id);
        if (r.deleted) { o.tombstoned = true; break; }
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
    const v = await verifyDeviceCert(cert, await cfg.identity(cert.body.tip_id), tombstone.body.at);
    if (!v.ok || !TOMB.verify(tombstone, v.devicePub) || tombstone.body.owner !== o.owner || tombstone.body.object_id !== object_id) throw HTTPError(403, "Tombstone refused.");
    o.tombstoned = true; o.events.push({ at: now(), what: "tombstone received" }); await save(o);
    const out = [];
    for (const c of o.copies) out.push(await svc.call(places.get(c.place_id), "DELETE", `/v1/vault/objects/${object_id}`, { tombstone, cert }).then(() => ({ place_id: c.place_id, ok: true }), (e) => ({ place_id: c.place_id, ok: false, error: e.message })));
    return out;
  }

  // Keep headers and grants in step: push the newest owner-signed header to lagging places.
  async function reconcile(id) {
    const o = await load(id); if (!o || o.tombstoned) return;
    const metas = [];
    for (const c of o.copies.filter((x) => x.state !== "lost")) { try { metas.push({ c, m: await svc.meta(places.get(c.place_id), id) }); } catch {} }
    const newest = metas.reduce((a, b) => (b.m.header_counter > (a?.m.header_counter ?? -1) ? b : a), null);
    if (!newest) return;
    for (const { c, m } of metas) {
      if (m.header_counter < newest.m.header_counter && newest.m.header_update) await svc.call(places.get(c.place_id), "PUT", `/v1/vault/objects/${id}/header`, { header: newest.m.header, update: newest.m.header_update.update, cert: newest.m.header_update.cert }).catch(() => {});
      for (const g of newest.m.grants) if (!m.grants.some((x) => x.grant.sig === g.grant.sig)) await svc.call(places.get(c.place_id), "POST", `/v1/vault/objects/${id}/grants`, { grant: g.grant, cert: g.cert }).catch(() => {});
    }
  }

  // ---------- HTTP API (owner-facing)
  const readBody = (req) => new Promise((res, rej) => { const ch = []; let n = 0; req.on("data", (c) => { n += c.length; if (n > 1 << 20) { rej(HTTPError(413, "too large")); req.destroy(); } else ch.push(c); }); req.on("end", () => res(new Uint8Array(Buffer.concat(ch)))); req.on("error", rej); });
  async function ownerAuth(req, path, body) {
    const cert = parseCertHeader(req.headers["x-tip-vault-cert"] ?? "");
    const v = await verifyDeviceCert(cert, await cfg.identity(cert.body.tip_id), now()); if (!v.ok) throw HTTPError(401, v.why);
    const r = await verifyRequestSig({ method: req.method, path, body, headers: req.headers, devicePub: v.devicePub, now: now() }); if (!r.ok) throw HTTPError(401, r.why);
    return v;
  }
  const server = http.createServer(async (req, res) => {
    const send = (s, o) => { res.writeHead(s, { "content-type": "application/json", "access-control-allow-origin": cfg.corsOrigin ?? "*" }); res.end(JSON.stringify(o)); };
    if (req.method === "OPTIONS") { res.writeHead(204, { "access-control-allow-origin": cfg.corsOrigin ?? "*", "access-control-allow-headers": "content-type, x-tip-vault-cert, x-tip-vault-ts, x-tip-vault-nonce, x-tip-vault-sig", "access-control-allow-methods": "GET, POST, OPTIONS" }); return res.end(); }
    try {
      const url = new URL(req.url, "http://x"); const seg = url.pathname.split("/").filter(Boolean);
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
  return { server, port: server.address().port, register, fill, auditAll, auditOne, deleteObject, reconcile, load, save, summary, choosePlaces, async close() { clearInterval(timer); await new Promise((r) => server.close(r)); } };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { readFileSync } = await import("node:fs");
  const { createIdentityResolver } = await import("../server/identity.js");
  const env = process.env; const k = JSON.parse(readFileSync(env.VAULT_AUDIT_KEY_FILE, "utf8"));
  const places = JSON.parse(readFileSync(env.VAULT_PLACES_FILE, "utf8"));
  const c = await createCoordinator({ dataDir: env.VAULT_DATA_DIR ?? "./audit", places, sigSk: unb64(k.sig_sk), sigPub: unb64(k.sig_pub), kemSk: unb64(k.kem_sk), kemPub: unb64(k.kem_pub), identity: createIdentityResolver({ baseUrl: env.VAULT_IDENTITY_URL }), port: Number(env.VAULT_PORT ?? 7670), host: env.VAULT_HOST ?? "0.0.0.0", corsOrigin: env.VAULT_CORS_ORIGIN, auditEveryMs: Number(env.VAULT_AUDIT_EVERY_MS ?? 24 * 3600 * 1000), auditBlocks: Number(env.VAULT_AUDIT_BLOCKS ?? 32), log: (...a) => console.log("[vault audit]", ...a) });
  console.log(`[vault audit] listening on ${c.port}, ${places.length} places`);
}
