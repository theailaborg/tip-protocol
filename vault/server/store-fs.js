// Disk storage for one vault place. Layout under dataDir:
//   objects/<id>/meta.json   header, receipt, record, history, slot, state
//   objects/<id>/seg/<i>     sealed segment bytes
//   objects/<id>/leaves      32-byte leaf hashes of the 64 KiB audit blocks
//   objects/<id>/thumb       sealed thumbnail
//   accounts/<sha>.json      encrypted account records
//   tombstones/<id>.json     kept forever
// store-s3.js and store-azure.js implement the same methods on object storage (see
// store-object.js); server/store.js picks one from the environment.
import { mkdir, readFile, writeFile, rm, readdir, rename, stat } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";

const safeId = (id) => { if (!/^[A-Za-z0-9_-]{8,64}$/.test(id)) throw Object.assign(new Error("bad object id"), { status: 400 }); return id; };
const acctFile = (tipId) => createHash("sha256").update(tipId).digest("hex") + ".json";

// Space a file takes beyond its sealed bytes (record, header, thumbnail, leaves, meta), so a
// flood of tiny files still counts against the allowance (security review round 2, M4).
import { OBJECT_OVERHEAD } from "../lib/format.js";
export { OBJECT_OVERHEAD };
// The file's history counts too (security review round 3, finding 3).
export const chargeOf = (m) => (m.stored_len || 0) + (m.record?.ct?.length || 0) + (m.log?.length ? JSON.stringify(m.log).length : 0) + OBJECT_OVERHEAD;

// In-memory indexes, rebuilt at start: owner -> files, recipient -> files. Shared by every store.
export function createIndex() {
  const byOwner = new Map(), byGrantee = new Map(), byPayer = new Map(), entry = new Map();
  function unindex(id) {
    const e = entry.get(id); if (!e) return;
    byOwner.get(e.owner)?.delete(id); if (e.payer) byPayer.get(e.payer)?.delete(id); for (const t of e.grantees) byGrantee.get(t)?.delete(id); entry.delete(id);
  }
  function index(id, m) {
    unindex(id); if (!m) return;
    // Everyone who can open the file or manage it: co-owners and the people it is shared with.
    const fs = m.file_state; const grantees = fs ? [...new Set([...Object.keys(fs.owners ?? {}), ...Object.keys(fs.readers ?? {}), ...Object.keys(fs.editors ?? {})])].filter((x) => x !== m.owner) : [];
    const e = { owner: m.owner, ...(m.payer && !m.drop ? { payer: m.payer } : {}), bytes: chargeOf(m), state: m.state, expires_at: m.expires_at ?? 0, grantees };
    entry.set(id, e);
    // An upload from a request link is not the owner's yet: it never counts toward their uploads
    // at a time, their file count or their allowance at this place (SPEC section 22).
    const ok = m.drop ? "drop|" + m.owner : m.owner;
    if (!byOwner.has(ok)) byOwner.set(ok, new Map()); byOwner.get(ok).set(id, e);
    for (const t of grantees) { if (!byGrantee.has(t)) byGrantee.set(t, new Set()); byGrantee.get(t).add(id); }
    // A file billed to someone other than its creator (SPEC section 19) counts toward that payer.
    if (e.payer) { if (!byPayer.has(e.payer)) byPayer.set(e.payer, new Map()); byPayer.get(e.payer).set(id, e); }
  }
  return {
    entry, index, unindex,
    // Bytes charged to a TIP-ID at this place: their own files not billed to another, and files billed to them.
    chargedBytes(tip) { let n = 0; for (const e of (byOwner.get(tip) ?? new Map()).values()) if (!e.payer) n += e.bytes; for (const e of (byPayer.get(tip) ?? new Map()).values()) n += e.bytes; return n; },
    ownerObjects(owner) { return [...(byOwner.get(owner) ?? new Map()).entries()].map(([id, e]) => ({ id, ...e })); },
    // Files billed to a TIP-ID here: their own not billed to another, those billed to them, and uploads still waiting for them.
    billedObjects(tip) { return [...[...(byOwner.get(tip) ?? new Map()).values()].filter((e) => !e.payer), ...(byPayer.get(tip) ?? new Map()).values(), ...(byOwner.get("drop|" + tip) ?? new Map()).values()]; },
    personObjects(tipId) { return [...(byGrantee.get(tipId) ?? [])]; },
  };
}

export function createFsStore(dataDir) {
  const p = (...a) => join(dataDir, ...a);
  const { index, unindex, ownerObjects, personObjects, billedObjects, chargedBytes } = createIndex();
  async function atomicWrite(file, data) { const tmp = file + ".tmp" + process.pid + Math.random().toString(36).slice(2); await writeFile(tmp, data); await rename(tmp, file); }
  return {
    async init() {
      for (const d of ["objects", "accounts", "tombstones"]) await mkdir(p(d), { recursive: true });
      for (const id of await this.listObjects()) { try { index(id, JSON.parse(await readFile(p("objects", id, "meta.json"), "utf8"))); } catch {} }
    },
    ownerObjects, personObjects, billedObjects,
    async getMeta(id) { try { return JSON.parse(await readFile(p("objects", safeId(id), "meta.json"), "utf8")); } catch (e) { if (e.code === "ENOENT") return null; throw e; } },
    async putMeta(id, meta) { await mkdir(p("objects", safeId(id), "seg"), { recursive: true }); await atomicWrite(p("objects", id, "meta.json"), JSON.stringify(meta)); index(id, meta); },
    async putSegment(id, i, bytes) { await atomicWrite(p("objects", safeId(id), "seg", String(i)), bytes); },
    async getSegment(id, i) { try { return new Uint8Array(await readFile(p("objects", safeId(id), "seg", String(i)))); } catch (e) { if (e.code === "ENOENT") return null; throw e; } },
    async segmentCount(id) { try { return (await readdir(p("objects", safeId(id), "seg"))).filter((f) => /^\d+$/.test(f)).length; } catch { return 0; } },
    async putLeaves(id, buf) { await atomicWrite(p("objects", safeId(id), "leaves"), buf); },
    async getLeaves(id) { try { return new Uint8Array(await readFile(p("objects", safeId(id), "leaves"))); } catch { return null; } },
    async putTable(id, buf) { await atomicWrite(p("objects", safeId(id), "table"), buf); },
    async getTable(id) { try { return new Uint8Array(await readFile(p("objects", safeId(id), "table"))); } catch { return null; } },
    async putThumb(id, bytes) { await atomicWrite(p("objects", safeId(id), "thumb"), bytes); },
    async getThumb(id) { try { return new Uint8Array(await readFile(p("objects", safeId(id), "thumb"))); } catch { return null; } },
    async deleteObjectData(id) { await rm(p("objects", safeId(id)), { recursive: true, force: true }); unindex(id); },
    async listObjects() { try { return (await readdir(p("objects"))).filter((f) => /^[A-Za-z0-9_-]{8,64}$/.test(f)); } catch { return []; } },
    async getAccount(tipId) { try { return JSON.parse(await readFile(p("accounts", acctFile(tipId)), "utf8")); } catch { return null; } },
    async putAccount(tipId, rec) { await atomicWrite(p("accounts", acctFile(tipId)), JSON.stringify(rec)); },
    async deleteAccount(tipId) { await rm(p("accounts", acctFile(tipId)), { force: true }); },
    async getTombstone(id) { try { return JSON.parse(await readFile(p("tombstones", safeId(id) + ".json"), "utf8")); } catch { return null; } },
    async putTombstone(id, t) { await atomicWrite(p("tombstones", safeId(id) + ".json"), JSON.stringify(t)); },
    async deleteTombstone(id) { await rm(p("tombstones", safeId(id) + ".json"), { force: true }); },
    async usedBytes(tipId) { return chargedBytes(tipId); },
    async exists(id) { try { await stat(p("objects", safeId(id), "meta.json")); return true; } catch { return false; } },
  };
}
