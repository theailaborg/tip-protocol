// Object-storage place store, shared by store-s3.js and store-azure.js. Same methods as
// store-fs.js, so the gateway does not know which one it runs on.
//
// Why it is shaped this way (SPEC section 14b): cool tiers bill per write and per object
// (Azure Cold: USD 0.18 per 10,000 writes and a 90-day minimum; S3 Standard-IA and Glacier
// Instant Retrieval bill any object under 128 KB as 128 KB). One object per 1 MiB segment
// would pay those fees thousands of times per file. So:
//
//   staging (local disk, under the place's data volume)
//     <stagingDir>/<id>/seg/<i>, table, thumb, leaves     only while a file is uploading
//
//   bucket or container, under <prefix>
//     data/<id>    every sealed segment of one stored file, back to back, in ONE object.
//                  Written once when the file completes, by multipart upload (S3) or block
//                  list (Azure). Cool tier (configured), or the hot tier below a size floor.
//                  Read with HTTP Range requests: one segment, or one 64 KiB audit block.
//     aux/<id>     the segment table, thumbnail and audit leaves packed in one small object,
//                  written once at completion. Hot tier.
//     meta/<id>.json, acct/<sha>.json, tomb/<id>.json
//                  small JSON records that change (history, shares, deletion). Hot tier.
//
// A stored file is therefore 3 objects (1 cool, 2 hot) whatever its size. The data object is
// never rewritten in normal use: segments arrive only while a file is uploading, and the
// gateway refuses them after. A write to an already stored file (used by tests that simulate
// bit rot, and by an operator replacing a copy by hand) unpacks it to staging, applies the
// write and writes it again.
//
// One gateway process owns a prefix. The caches below assume no other writer.
import { TRASH_GRACE_MS } from "../lib/state.js";
import { mkdir, readFile, writeFile, rm, readdir, rename } from "node:fs/promises";
import { createReadStream } from "node:fs";
import { Readable } from "node:stream";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { createIndex } from "./store-fs.js";

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const safeId = (id) => { if (!ID_RE.test(id ?? "")) throw Object.assign(new Error("bad object id"), { status: 400 }); return id; };
const acctKey = (tipId) => createHash("sha256").update(tipId).digest("hex");
const AUX_MAGIC = "TVX1";

// Pack the small per-file parts into one object: magic, u32 header length, header JSON, bytes.
export function packAux(layout, parts) {
  const enc = new TextEncoder();
  const lens = { table: parts.table?.length ?? -1, thumb: parts.thumb?.length ?? -1, leaves: parts.leaves?.length ?? -1 };
  const head = enc.encode(JSON.stringify({ v: 1, ...layout, lens }));
  const body = [parts.table, parts.thumb, parts.leaves].filter(Boolean);
  const out = new Uint8Array(8 + head.length + body.reduce((a, b) => a + b.length, 0));
  out.set(enc.encode(AUX_MAGIC), 0); new DataView(out.buffer).setUint32(4, head.length); out.set(head, 8);
  let o = 8 + head.length; for (const b of body) { out.set(b, o); o += b.length; }
  return out;
}
export function unpackAux(buf) {
  if (new TextDecoder().decode(buf.subarray(0, 4)) !== AUX_MAGIC) throw new Error("bad aux object");
  const hl = new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(4);
  const head = JSON.parse(new TextDecoder().decode(buf.subarray(8, 8 + hl)));
  let o = 8 + hl; const parts = {};
  for (const k of ["table", "thumb", "leaves"]) { const n = head.lens[k]; if (n >= 0) { parts[k] = buf.slice(o, o + n); o += n; } else parts[k] = null; }
  if (o !== buf.length) throw new Error("bad aux object length");
  return { layout: head, ...parts };
}
// Byte range of segment i inside the data object.
const segRange = (L, i) => {
  if (!Number.isSafeInteger(i) || i < 0 || i >= L.n) return null;
  const start = i * L.stride; return [start, i === L.n - 1 ? L.size : start + L.stride];
};

// A small LRU bounded by total bytes.
function lru(maxBytes) {
  const m = new Map(); let total = 0;
  const size = (v) => (typeof v === "string" ? v.length * 2 : v?.byteLength ?? 64);
  return {
    get(k) { if (!m.has(k)) return undefined; const v = m.get(k); m.delete(k); m.set(k, v); return v; },
    set(k, v) { this.delete(k); const s = size(v); if (s > maxBytes) return; m.set(k, v); total += s; while (total > maxBytes) { const [ok, ov] = m.entries().next().value; m.delete(ok); total -= size(ov); } },
    delete(k) { if (m.has(k)) { total -= size(m.get(k)); m.delete(k); } },
  };
}

// backend: { name, init(), get(key), getRange(key, start, end), putSmall(key, bytes, type),
//            putData(key, openStream, size, { hot }), del(key), list(prefix) }
// Keys passed to the backend are relative to the configured prefix; the backend adds it.
export function createObjectStore(backend, { stagingDir, hotBelowBytes = 128 * 1024, metaCacheBytes = 64 << 20, auxCacheBytes = 32 << 20, log = () => {} } = {}) {
  if (!stagingDir) throw new Error("stagingDir is required");
  const ix = createIndex();
  const sweepInfo = new Map(); // id -> { state, expires_at, purge_after, legal_hold, trash_until }
  const metaCache = lru(metaCacheBytes), auxCache = lru(auxCacheBytes);
  const sp = (id, ...a) => join(stagingDir, safeId(id), ...a);
  const K = { meta: (id) => `meta/${id}.json`, aux: (id) => `aux/${id}`, data: (id) => `data/${id}`, acct: (t) => `acct/${acctKey(t)}.json`, tomb: (id) => `tomb/${id}.json` };
  const locks = new Map();
  async function withLock(id, fn) {
    const prev = locks.get(id) ?? Promise.resolve(); let release;
    const mine = new Promise((r) => { release = r; }); const chained = prev.then(() => mine);
    locks.set(id, chained); await prev;
    try { return await fn(); } finally { release(); if (locks.get(id) === chained) locks.delete(id); }
  }
  async function atomicWrite(file, data) { const tmp = file + ".tmp" + process.pid + Math.random().toString(36).slice(2); await writeFile(tmp, data); await rename(tmp, file); }
  const readOpt = async (f) => { try { return new Uint8Array(await readFile(f)); } catch (e) { if (e.code === "ENOENT") return null; throw e; } };
  async function staged(id) { try { await readdir(sp(id)); return true; } catch { return false; } }
  async function stagedSegs(id) { try { return (await readdir(sp(id, "seg"))).filter((f) => /^\d+$/.test(f)).map(Number).sort((a, b) => a - b); } catch { return []; } }
  function track(id, m) {
    ix.index(id, m);
    if (m) sweepInfo.set(id, { state: m.state, expires_at: m.expires_at ?? 0, purge_after: m.purge_after ?? 0, legal_hold: !!m.legal_hold, trash_until: m.state === "stored" && m.file_state?.trash ? m.file_state.trash.until + TRASH_GRACE_MS : 0, unreg_until: m.state === "stored" && m.needs_registration && !m.registered ? m.unregistered_until ?? 0 : 0 }); else sweepInfo.delete(id);
  }
  const getJson = async (key) => { const b = await backend.get(key); return b ? JSON.parse(new TextDecoder().decode(b)) : null; };
  const putJson = (key, v) => backend.putSmall(key, new TextEncoder().encode(typeof v === "string" ? v : JSON.stringify(v)), "application/json");

  async function getAux(id) {
    const c = auxCache.get(id); if (c !== undefined) return c;
    const b = await backend.get(K.aux(id)); if (!b) return null;
    const a = unpackAux(b); auxCache.set(id, a); return a;
  }

  // Staging -> one data object + one aux object. Called with the id's lock held.
  async function seal(id) {
    const segs = await stagedSegs(id);
    segs.forEach((x, k) => { if (x !== k) throw new Error(`segment ${k} is missing`); });
    const lens = []; for (const i of segs) lens.push((await readFile(sp(id, "seg", String(i)))).length);
    const n = lens.length, size = lens.reduce((a, b) => a + b, 0), stride = n ? lens[0] : 0;
    for (let i = 0; i < n - 1; i++) if (lens[i] !== stride) throw new Error("segments are not all the same length");
    if (n && lens[n - 1] > stride) throw new Error("the last segment is longer than the others");
    const hot = size < hotBelowBytes;
    if (n) {
      const open = () => Readable.from((async function* () { for (const i of segs) yield* createReadStream(sp(id, "seg", String(i))); })());
      await backend.putData(K.data(id), open, size, { hot });
    } else await backend.del(K.data(id));
    const parts = { table: await readOpt(sp(id, "table")), thumb: await readOpt(sp(id, "thumb")), leaves: await readOpt(sp(id, "leaves")) };
    const layout = { n, size, stride, tier: hot ? "hot" : "cool" };
    await backend.putSmall(K.aux(id), packAux(layout, parts), "application/octet-stream");
    auxCache.set(id, { layout, ...parts });
  }
  // A stored file back to staging, so one part of it can be replaced. Lock held.
  async function unseal(id, a) {
    await mkdir(sp(id, "seg"), { recursive: true });
    for (let i = 0; i < a.layout.n; i++) {
      const [s, e] = segRange(a.layout, i);
      const b = await backend.getRange(K.data(id), s, e); if (!b) throw new Error("the data object is missing");
      await atomicWrite(sp(id, "seg", String(i)), b);
    }
    for (const k of ["table", "thumb", "leaves"]) if (a[k]) await atomicWrite(sp(id, k), a[k]);
  }
  // Write one staged part. If the file is already stored, unpack, write and pack it again.
  async function writePart(id, rel, bytes) {
    safeId(id);
    return withLock(id, async () => {
      const wasStaged = await staged(id);
      const a = wasStaged ? null : await getAux(id);
      if (a) await unseal(id, a);
      await mkdir(sp(id, "seg"), { recursive: true });
      await atomicWrite(sp(id, ...rel), bytes);
      if (a) { await seal(id); await rm(sp(id), { recursive: true, force: true }); }
    });
  }
  async function readPart(id, k) {
    const s = await readOpt(sp(id, k)); if (s) return s;
    return (await getAux(id))?.[k] ?? null;
  }

  return {
    backend: backend.name, _backend: backend,
    async init() {
      await mkdir(stagingDir, { recursive: true });
      await backend.init?.();
      const ids = [];
      for await (const key of backend.list("meta/")) { const id = key.slice(5).replace(/\.json$/, ""); if (ID_RE.test(id)) ids.push(id); }
      // Rebuild the indexes from every record, a few at a time.
      for (let k = 0; k < ids.length; k += 16) {
        await Promise.all(ids.slice(k, k + 16).map(async (id) => { try { const m = await this.getMeta(id); if (m) track(id, m); } catch (e) { log("could not read", id, e.message); } }));
      }
    },
    ownerObjects: ix.ownerObjects, personObjects: ix.personObjects, billedObjects: ix.billedObjects,
    async getMeta(id) {
      safeId(id);
      let s = metaCache.get(id);
      if (s === undefined) { const b = await backend.get(K.meta(id)); if (!b) return null; s = new TextDecoder().decode(b); metaCache.set(id, s); }
      return JSON.parse(s);
    },
    async putMeta(id, meta) {
      safeId(id);
      return withLock(id, async () => {
        // A file that just completed: its staged segments become one data object first, so a
        // record never says "stored" before the bytes are in the bucket.
        // An upload from a request link waits in quarantine sealed the same way (SPEC section 22).
        const sealing = (meta.state === "stored" || meta.state === "quarantined") && (await staged(id));
        if (sealing) await seal(id);
        const s = JSON.stringify(meta);
        await putJson(K.meta(id), s); metaCache.set(id, s); track(id, meta);
        if (sealing) await rm(sp(id), { recursive: true, force: true });
        else if (meta.state === "uploading") await mkdir(sp(id, "seg"), { recursive: true });
      });
    },
    putSegment(id, i, bytes) { if (!Number.isSafeInteger(i) || i < 0) throw Object.assign(new Error("bad segment"), { status: 400 }); return writePart(id, ["seg", String(i)], bytes); },
    async getSegment(id, i) {
      safeId(id);
      const s = await readOpt(sp(id, "seg", String(Number(i)))); if (s) return s;
      const a = await getAux(id); if (!a) return null;
      const r = segRange(a.layout, Number(i)); if (!r) return null;
      return backend.getRange(K.data(id), r[0], r[1]);
    },
    // Any byte range of the stored copy (an audit block), in one ranged read. Null while the
    // file is still in staging; the gateway then reads it segment by segment.
    async readRange(id, start, end) {
      safeId(id);
      if (await staged(id)) return null;
      const a = await getAux(id); if (!a) return null;
      if (!(Number.isSafeInteger(start) && Number.isSafeInteger(end) && 0 <= start && start < end && end <= a.layout.size)) return null;
      return backend.getRange(K.data(id), start, end);
    },
    async segmentCount(id) { const s = await stagedSegs(id); if (s.length) return s.length; return (await getAux(id))?.layout.n ?? 0; },
    putLeaves(id, buf) { return writePart(id, ["leaves"], buf); },
    getLeaves(id) { safeId(id); return readPart(id, "leaves"); },
    putTable(id, buf) { return writePart(id, ["table"], buf); },
    getTable(id) { safeId(id); return readPart(id, "table"); },
    putThumb(id, bytes) { return writePart(id, ["thumb"], bytes); },
    getThumb(id) { safeId(id); return readPart(id, "thumb"); },
    async deleteObjectData(id) {
      safeId(id);
      return withLock(id, async () => {
        await rm(sp(id), { recursive: true, force: true });
        // Data first, the record last: a failed run is retried by the next sweep. A bucket with
        // Object Lock keeps the locked version until its date; this only hides it.
        for (const k of [K.data(id), K.aux(id), K.meta(id)]) await backend.del(k);
        auxCache.delete(id); metaCache.delete(id); track(id, null);
      });
    },
    async listObjects() { return [...new Set([...ix.entry.keys(), ...(await readdir(stagingDir).catch(() => [])).filter((f) => ID_RE.test(f))])]; },
    // Files the sweep may act on (upload expired, or deleted and due), from memory, so the
    // minute-by-minute sweep does not read every record from the bucket.
    sweepCandidates(t) {
      const out = [];
      for (const [id, e] of sweepInfo) if ((e.state === "uploading" && e.expires_at < t) || (e.state === "quarantined" && e.expires_at < t) || (e.state === "deleted" && e.purge_after <= t && !e.legal_hold) || (e.trash_until && e.trash_until <= t) || (e.unreg_until && e.unreg_until <= t)) out.push(id);
      return out;
    },
    async getAccount(tipId) { return getJson(K.acct(tipId)); },
    async putAccount(tipId, rec) { await putJson(K.acct(tipId), rec); },
    async deleteAccount(tipId) { await backend.del(K.acct(tipId)); },
    async getTombstone(id) { return getJson(K.tomb(safeId(id))); },
    async putTombstone(id, t) { await putJson(K.tomb(safeId(id)), t); },
    async deleteTombstone(id) { await backend.del(K.tomb(safeId(id))); },
    async usedBytes(tipId) { return ix.chargedBytes(tipId); },
    async exists(id) { return !!(await this.getMeta(id)); },
  };
}

// An in-memory backend for tests: counts every request and remembers each object's tier.
export function memoryBackend() {
  const objs = new Map(); const calls = { get: 0, range: 0, putSmall: 0, putData: 0, del: 0, list: 0 };
  return {
    name: "memory", objs, calls,
    async get(k) { calls.get++; return objs.has(k) ? objs.get(k).bytes.slice() : null; },
    async getRange(k, s, e) { calls.range++; const o = objs.get(k); return o ? o.bytes.slice(s, e) : null; },
    async putSmall(k, b) { calls.putSmall++; objs.set(k, { bytes: new Uint8Array(b), tier: "hot" }); },
    async putData(k, open, size, { hot }) { calls.putData++; const ch = []; for await (const c of open()) ch.push(c); const b = new Uint8Array(Buffer.concat(ch)); if (b.length !== size) throw new Error("size mismatch"); objs.set(k, { bytes: b, tier: hot ? "hot" : "cool" }); },
    async del(k) { calls.del++; objs.delete(k); },
    async *list(prefix) { calls.list++; for (const k of objs.keys()) if (k.startsWith(prefix)) yield k; },
  };
}
