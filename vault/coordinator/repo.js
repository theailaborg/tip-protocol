// The audit service's store (SPEC section 17). One SQLite database in the service's data folder,
// with indexes for every question a request asks, so no request reads every file. It replaces
// one JSON file per file and whole-service JSON maps, which grew with every person and every
// share. SQLite is built into Node (node:sqlite), so there is no server to run; the interface is
// small enough to move to PostgreSQL by replacing this module.
//
// On first start it imports the JSON files the earlier versions wrote, once, in one transaction.
// Each file record is also written back to its JSON file for one release, so rolling back to the
// previous version loses nothing.
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync, existsSync, writeFileSync, renameSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS objects (
  object_id   TEXT PRIMARY KEY,
  owner       TEXT NOT NULL,
  tombstoned  INTEGER NOT NULL DEFAULT 0,
  trash_until INTEGER,
  json        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS objects_owner ON objects (owner, tombstoned);
CREATE INDEX IF NOT EXISTS objects_trash ON objects (trash_until) WHERE trash_until IS NOT NULL;
CREATE TABLE IF NOT EXISTS person_docs (
  kind TEXT NOT NULL,
  tip  TEXT NOT NULL,
  json TEXT NOT NULL,
  PRIMARY KEY (kind, tip)
);
CREATE TABLE IF NOT EXISTS tickets (
  object_id  TEXT PRIMARY KEY,
  owner      TEXT NOT NULL,
  place_id   TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  kept_until INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tickets_owner ON tickets (owner, kept_until);
CREATE INDEX IF NOT EXISTS tickets_kept ON tickets (kept_until);
CREATE TABLE IF NOT EXISTS resources (
  kind      TEXT NOT NULL,
  id        TEXT NOT NULL,
  creator   TEXT NOT NULL,
  parent    TEXT,
  space_seq INTEGER NOT NULL,
  json      TEXT NOT NULL,
  PRIMARY KEY (kind, id)
);
CREATE INDEX IF NOT EXISTS resources_children ON resources (creator, parent, kind, id);
CREATE INDEX IF NOT EXISTS resources_changes ON resources (creator, space_seq);
CREATE TABLE IF NOT EXISTS resource_events (
  kind TEXT NOT NULL,
  id   TEXT NOT NULL,
  seq  INTEGER NOT NULL,
  json TEXT NOT NULL,
  PRIMARY KEY (kind, id, seq)
);
CREATE TABLE IF NOT EXISTS kv (
  k    TEXT PRIMARY KEY,
  json TEXT NOT NULL
);
`;

const safeName = (id) => String(id).replace(/[^A-Za-z0-9_-]/g, "");
const readJson = (f, dflt) => { try { return JSON.parse(readFileSync(f, "utf8")); } catch { return dflt; } };

export function openRepo(dir, { mirrorJson = true } = {}) {
  mkdirSync(dir, { recursive: true });
  const db = new DatabaseSync(join(dir, "audit.db"));
  db.exec(SCHEMA);
  const q = (sql) => db.prepare(sql);
  const st = {
    objGet: q("SELECT json FROM objects WHERE object_id = ?"),
    objPut: q("INSERT INTO objects (object_id, owner, tombstoned, trash_until, json) VALUES (?, ?, ?, ?, ?) ON CONFLICT (object_id) DO UPDATE SET owner = excluded.owner, tombstoned = excluded.tombstoned, trash_until = excluded.trash_until, json = excluded.json"),
    objPage: q("SELECT object_id FROM objects WHERE object_id > ? ORDER BY object_id LIMIT ?"),
    objByOwner: q("SELECT json FROM objects WHERE owner = ? AND tombstoned = 0 AND object_id > ? ORDER BY object_id LIMIT ?"),
    objTrashDue: q("SELECT object_id FROM objects WHERE trash_until IS NOT NULL AND trash_until <= ? AND tombstoned = 0 ORDER BY trash_until LIMIT ?"),
    objCount: q("SELECT COUNT(*) AS n FROM objects"),
    docGet: q("SELECT json FROM person_docs WHERE kind = ? AND tip = ?"),
    docPut: q("INSERT INTO person_docs (kind, tip, json) VALUES (?, ?, ?) ON CONFLICT (kind, tip) DO UPDATE SET json = excluded.json"),
    docDel: q("DELETE FROM person_docs WHERE kind = ? AND tip = ?"),
    tGet: q("SELECT owner, place_id, expires_at, kept_until FROM tickets WHERE object_id = ?"),
    tPut: q("INSERT INTO tickets (object_id, owner, place_id, expires_at, kept_until) VALUES (?, ?, ?, ?, ?) ON CONFLICT (object_id) DO UPDATE SET owner = excluded.owner, place_id = excluded.place_id, expires_at = excluded.expires_at, kept_until = excluded.kept_until"),
    tDel: q("DELETE FROM tickets WHERE object_id = ?"),
    tCount: q("SELECT SUM(CASE WHEN expires_at >= ? THEN 1 ELSE 0 END) AS open, COUNT(*) AS kept FROM tickets WHERE owner = ? AND kept_until >= ?"),
    tPrune: q("DELETE FROM tickets WHERE kept_until < ?"),
    rGet: q("SELECT json FROM resources WHERE kind = ? AND id = ?"),
    rPut: q("INSERT INTO resources (kind, id, creator, parent, space_seq, json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (kind, id) DO UPDATE SET parent = excluded.parent, space_seq = excluded.space_seq, json = excluded.json"),
    rChildren: q("SELECT json FROM resources WHERE creator = ? AND parent IS ? AND (kind > ? OR (kind = ? AND id > ?)) ORDER BY kind, id LIMIT ?"),
    rChanges: q("SELECT json, space_seq FROM resources WHERE creator = ? AND space_seq > ? ORDER BY space_seq LIMIT ?"),
    rEvAdd: q("INSERT INTO resource_events (kind, id, seq, json) VALUES (?, ?, ?, ?)"),
    rEvPage: q("SELECT json FROM resource_events WHERE kind = ? AND id = ? AND seq > ? ORDER BY seq LIMIT ?"),
    kvGet: q("SELECT json FROM kv WHERE k = ?"),
    kvPut: q("INSERT INTO kv (k, json) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET json = excluded.json"),
  };
  const tx = (fn) => { db.exec("BEGIN IMMEDIATE"); try { const r = fn(); db.exec("COMMIT"); return r; } catch (e) { db.exec("ROLLBACK"); throw e; } };
  const objectRow = (o) => [o.object_id, o.owner, o.tombstoned ? 1 : 0, !o.tombstoned && Number.isSafeInteger(o.state?.trash?.until) ? o.state.trash.until : null, JSON.stringify(o)];
  const mirror = (o) => {
    if (!mirrorJson) return;
    const f = join(dir, "objects", safeName(o.object_id) + ".json");
    try { mkdirSync(join(dir, "objects"), { recursive: true }); writeFileSync(f + ".tmp", JSON.stringify(o)); renameSync(f + ".tmp", f); } catch { /* the database is the record */ }
  };

  const repo = {
    db,
    objects: {
      get(id) { const r = st.objGet.get(String(id)); return r ? JSON.parse(r.json) : null; },
      put(o) { st.objPut.run(...objectRow(o)); mirror(o); },
      // One page of ids in id order: callers walk every file in bounded batches.
      page(after = "", limit = 1000) { return st.objPage.all(after, limit).map((r) => r.object_id); },
      *pages(limit = 1000) { let after = ""; for (;;) { const ids = st.objPage.all(after, limit).map((r) => r.object_id); if (!ids.length) return; yield ids; after = ids[ids.length - 1]; } },
      // Live files an account created, in pages (billing notices and orders).
      *byOwner(owner, limit = 500) { let after = ""; for (;;) { const rows = st.objByOwner.all(owner, after, limit).map((r) => JSON.parse(r.json)); if (!rows.length) return; yield rows; after = rows[rows.length - 1].object_id; } },
      trashDue(t, limit = 500) { return st.objTrashDue.all(t, limit).map((r) => r.object_id); },
      count() { return st.objCount.get().n; },
    },
    docs: {
      get(kind, tip, dflt) { const r = st.docGet.get(kind, tip); return r ? JSON.parse(r.json) : dflt; },
      put(kind, tip, v) { st.docPut.run(kind, tip, JSON.stringify(v)); },
      del(kind, tip) { st.docDel.run(kind, tip); },
    },
    tickets: {
      get(id) { const r = st.tGet.get(String(id)); return r ? { owner: r.owner, place_id: r.place_id, expires_at: r.expires_at, kept_until: r.kept_until } : null; },
      set(id, t) { st.tPut.run(String(id), t.owner, t.place_id, t.expires_at, t.kept_until); },
      del(id) { return st.tDel.run(String(id)).changes > 0; },
      counts(owner, t) { const r = st.tCount.get(t, owner, t); return { open: Number(r.open ?? 0), kept: Number(r.kept ?? 0) }; },
      prune(t) { st.tPrune.run(t); },
    },
    // Folders and logical files (SPEC section 18): current state indexed by owner and parent, and
    // each person's changes numbered (space_seq) so a device catches up from where it stopped.
    resources: {
      get(kind, id) { const r = st.rGet.get(kind, String(id)); return r ? JSON.parse(r.json) : null; },
      // The new state and its one event, together; space_seq is the person's next change number.
      commit(state, event) {
        return tx(() => {
          const cur = repo.docs.get("space", state.creator, { seq: 0 }); const n = cur.seq + 1;
          st.rPut.run(state.kind, state.id, state.creator, state.parent ?? null, n, JSON.stringify(state));
          st.rEvAdd.run(state.kind, state.id, state.seq, JSON.stringify(event));
          repo.docs.put("space", state.creator, { seq: n });
          return n;
        });
      },
      // One page of what a folder holds (parent null: the top level), in kind and id order.
      children(creator, parent, { after = null, limit = 200 } = {}) {
        const [ak, ai] = after ? after.split(":") : ["", ""];
        return st.rChildren.all(creator, parent ?? null, ak, ak, ai, Math.min(limit, 500)).map((r) => JSON.parse(r.json));
      },
      changes(creator, after = 0, limit = 500) { return st.rChanges.all(creator, after, Math.min(limit, 1000)).map((r) => ({ space_seq: r.space_seq, state: JSON.parse(r.json) })); },
      events(kind, id, after = 0, limit = 200) { return st.rEvPage.all(kind, String(id), after, Math.min(limit, 500)).map((r) => JSON.parse(r.json)); },
    },
    kv: {
      get(k, dflt) { const r = st.kvGet.get(k); return r ? JSON.parse(r.json) : dflt; },
      put(k, v) { st.kvPut.run(k, JSON.stringify(v)); },
    },
    tx,
    close() { db.close(); },
  };
  importLegacy(dir, repo);
  return repo;
}

// One-time import of what earlier versions kept in JSON files. Idempotent: it runs only while the
// database has never been filled, and every file it reads stays where it is.
function importLegacy(dir, repo) {
  if (repo.kv.get("imported_v1", null)) return;
  repo.tx(() => {
    const od = join(dir, "objects");
    if (existsSync(od)) for (const f of readdirSync(od)) {
      if (!f.endsWith(".json")) continue;
      const o = readJson(join(od, f), null); if (o?.object_id && o.owner) repo.db.prepare("INSERT OR IGNORE INTO objects (object_id, owner, tombstoned, trash_until, json) VALUES (?, ?, ?, ?, ?)").run(o.object_id, o.owner, o.tombstoned ? 1 : 0, !o.tombstoned && Number.isSafeInteger(o.state?.trash?.until) ? o.state.trash.until : null, JSON.stringify(o));
    }
    // Notices were kept per person under the SHA-256 of the TIP-ID; each notice names its file,
    // not its person, so they are re-keyed by the hash until the person next reads them.
    const nd = join(dir, "notices");
    if (existsSync(nd)) for (const f of readdirSync(nd)) {
      if (!/^[0-9a-f]{64}\.json$/.test(f)) continue;
      const list = readJson(join(nd, f), null); if (Array.isArray(list)) repo.docs.put("notices-h", f.slice(0, 64), list);
    }
    const tickets = readJson(join(dir, "tickets.json"), {});
    for (const [id, t] of Object.entries(tickets)) if (t?.owner && t.place_id && Number.isSafeInteger(t.expires_at)) repo.tickets.set(id, { owner: t.owner, place_id: t.place_id, expires_at: t.expires_at, kept_until: t.kept_until ?? t.expires_at });
    const prefs = readJson(join(dir, "sharing-prefs.json"), {});
    for (const [tip, p] of Object.entries(prefs)) if (p && typeof p === "object") repo.docs.put("prefs", tip, p);
    const shares = readJson(join(dir, "shares.json"), { sent: {}, received: {} });
    for (const side of ["sent", "received"]) for (const [tip, list] of Object.entries(shares?.[side] ?? {})) if (Array.isArray(list)) repo.docs.put("shares-" + side, tip, list);
    const ops = readJson(join(dir, "ops.json"), null); if (ops) repo.kv.put("ops", ops);
    const hold = readJson(join(dir, "hold-notices.json"), null); if (hold) repo.kv.put("hold-notices", hold);
    repo.kv.put("imported_v1", { at: Date.now() });
  });
}
export const noticeHash = (tip) => createHash("sha256").update(tip).digest("hex");
