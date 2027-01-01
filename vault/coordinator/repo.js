// The audit service's store (SPEC section 17). One SQLite database in the service's data folder,
// with indexes for every question a request asks, so no request reads every file. It replaces
// one JSON file per file and whole-service JSON maps, which grew with every person and every
// share. SQLite is built into Node (node:sqlite), so there is no server to run; the interface is
// small enough to move to PostgreSQL by replacing this module.
//
// On first start it imports the JSON files the earlier versions wrote, once, in one transaction.
// Rolling back: run exportLegacy (coordinator/export-legacy.js) before the earlier version starts.
// It writes every record back to the JSON files that version reads and marks the database; the
// next start of this version imports those files again, so changes made in either direction stay.
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync, existsSync, writeFileSync, renameSync, mkdirSync, fsyncSync, openSync, closeSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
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
CREATE TABLE IF NOT EXISTS resource_objects (
  object_id TEXT PRIMARY KEY,
  kind      TEXT NOT NULL,
  id        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS resources_folders ON resources (creator, parent) WHERE kind = 'folder';
CREATE TABLE IF NOT EXISTS scope_members (
  tip    TEXT NOT NULL,
  root   TEXT NOT NULL,
  owner  TEXT NOT NULL,
  status TEXT NOT NULL,
  role   TEXT NOT NULL,
  PRIMARY KEY (tip, root)
);
CREATE INDEX IF NOT EXISTS scope_members_root ON scope_members (root);
CREATE TABLE IF NOT EXISTS links (
  id         TEXT PRIMARY KEY,
  owner      TEXT NOT NULL,
  object_id  TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  live       INTEGER NOT NULL DEFAULT 1,
  json       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS links_object ON links (object_id, live);
CREATE INDEX IF NOT EXISTS links_owner ON links (owner, live, expires_at);
CREATE TABLE IF NOT EXISTS drop_requests (
  id         TEXT PRIMARY KEY,
  owner      TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  live       INTEGER NOT NULL DEFAULT 1,
  json       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS drop_requests_owner ON drop_requests (owner, live, expires_at);
CREATE TABLE IF NOT EXISTS drop_uploads (
  object_id  TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  owner      TEXT NOT NULL,
  state      TEXT NOT NULL,
  at         INTEGER NOT NULL,
  json       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS drop_uploads_request ON drop_uploads (request_id, state);
CREATE INDEX IF NOT EXISTS drop_uploads_owner ON drop_uploads (owner, state, at);
CREATE TABLE IF NOT EXISTS comments (
  id         TEXT PRIMARY KEY,
  object_id  TEXT NOT NULL,
  by_tip     TEXT NOT NULL,
  at         INTEGER NOT NULL,
  parent     TEXT,
  removed    INTEGER NOT NULL DEFAULT 0,
  json       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS comments_object ON comments (object_id, at, id);
CREATE INDEX IF NOT EXISTS comments_by ON comments (by_tip, at);
CREATE INDEX IF NOT EXISTS comments_parent ON comments (parent) WHERE parent IS NOT NULL;
CREATE TABLE IF NOT EXISTS kv (
  k    TEXT PRIMARY KEY,
  json TEXT NOT NULL
);
`;

const BILLED = "COALESCE(payer, pending_payer, owner)";
const safeName = (id) => String(id).replace(/[^A-Za-z0-9_-]/g, "");
const clamp = (n, max) => { n = Math.trunc(Number(n)); return Number.isFinite(n) && n >= 1 ? Math.min(n, max) : max; };
const readJson = (f, dflt) => { try { return JSON.parse(readFileSync(f, "utf8")); } catch { return dflt; } };

export function openRepo(dir) {
  mkdirSync(dir, { recursive: true });
  const db = new DatabaseSync(join(dir, "audit.db"));
  db.exec(SCHEMA);
  db.exec("PRAGMA secure_delete = ON");
  // Shared folders (SPEC section 19): each item names the shared folder it sits in, if any.
  if (!db.prepare("PRAGMA table_info(resources)").all().some((c) => c.name === "scope")) db.exec("ALTER TABLE resources ADD COLUMN scope TEXT");
  db.exec("CREATE INDEX IF NOT EXISTS resources_scope ON resources (scope, space_seq) WHERE scope IS NOT NULL");
  // A file billed to someone other than its creator (an editor's file in a shared folder, SPEC
  // section 19) names its payer, so the payer's billing reaches it.
  if (!db.prepare("PRAGMA table_info(objects)").all().some((c) => c.name === "payer")) db.exec("ALTER TABLE objects ADD COLUMN payer TEXT");
  db.exec("CREATE INDEX IF NOT EXISTS objects_payer ON objects (payer, tombstoned) WHERE payer IS NOT NULL");
  // An editor's upload for a shared folder: the folder it is for, the payer while it waits to
  // go in (pending_payer), and what it costs counted as places count (charge), so waiting and
  // billed totals are read from the files themselves and never drift.
  for (const [c, ty] of [["pending_payer", "TEXT"], ["payer_root", "TEXT"], ["charge", "INTEGER"]]) if (!db.prepare("PRAGMA table_info(objects)").all().some((x) => x.name === c)) db.exec(`ALTER TABLE objects ADD COLUMN ${c} ${ty}`);
  db.exec("CREATE INDEX IF NOT EXISTS objects_pending ON objects (pending_payer, tombstoned) WHERE pending_payer IS NOT NULL");
  db.exec("CREATE INDEX IF NOT EXISTS objects_payer_root ON objects (owner, payer_root, tombstoned) WHERE payer_root IS NOT NULL");
  db.exec(`CREATE INDEX IF NOT EXISTS objects_billed ON objects (${BILLED}, tombstoned, trash_until)`);
  db.exec("CREATE INDEX IF NOT EXISTS resource_objects_item ON resource_objects (kind, id)");
  // A ticket for an editor's upload into a shared folder names its payer, the folder and the
  // bytes reserved against the payer's room until the file is registered (SPEC section 19).
  for (const [c, ty] of [["payer", "TEXT"], ["root", "TEXT"], ["bytes", "INTEGER"], ["revoked", "INTEGER"]]) if (!db.prepare("PRAGMA table_info(tickets)").all().some((x) => x.name === c)) db.exec(`ALTER TABLE tickets ADD COLUMN ${c} ${ty}`);
  db.exec("CREATE INDEX IF NOT EXISTS tickets_payer ON tickets (payer, expires_at) WHERE payer IS NOT NULL");
  // Items made inside a shared folder by an earlier release (after a rollback) lack the column:
  // give each the shared folder of its parent, level by level.
  for (let i = 0; i < 70; i++) if (!db.prepare("UPDATE resources SET scope = (SELECT p.scope FROM resources p WHERE p.kind = 'folder' AND p.id = resources.parent) WHERE scope IS NULL AND parent IS NOT NULL AND EXISTS (SELECT 1 FROM resources p WHERE p.kind = 'folder' AND p.id = resources.parent AND p.scope IS NOT NULL)").run().changes) break;
  const q = (sql) => db.prepare(sql);
  const st = {
    objGet: q("SELECT json FROM objects WHERE object_id = ?"),
    objPut: q("INSERT INTO objects (object_id, owner, tombstoned, trash_until, json, payer, pending_payer, payer_root, charge) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (object_id) DO UPDATE SET owner = excluded.owner, tombstoned = excluded.tombstoned, trash_until = excluded.trash_until, json = excluded.json, payer = excluded.payer, pending_payer = excluded.pending_payer, payer_root = excluded.payer_root, charge = excluded.charge WHERE objects.owner <> 'erased'"),
    objPendPayer: q("SELECT COALESCE(SUM(charge), 0) AS n FROM objects WHERE pending_payer = ? AND tombstoned = 0"),
    objPendEditor: q("SELECT COALESCE(SUM(charge), 0) AS n FROM objects WHERE owner = ? AND payer_root = ? AND pending_payer IS NOT NULL AND tombstoned = 0"),
    objBilledEditor: q("SELECT COALESCE(SUM(charge), 0) AS n FROM objects WHERE owner = ? AND payer_root = ? AND payer IS NOT NULL AND tombstoned = 0"),
    objPendCount: q("SELECT COUNT(*) AS n FROM objects WHERE pending_payer IS NOT NULL AND tombstoned = 0"),
    objPendIds: q("SELECT object_id FROM objects WHERE pending_payer IS NOT NULL AND tombstoned = 0 AND object_id > ? ORDER BY object_id LIMIT ?"),
    objByPayer: q("SELECT json FROM objects WHERE payer = ? AND tombstoned = 0 AND object_id > ? ORDER BY object_id LIMIT ?"),
// What an account is billed for (SPEC section 24): its payer, else who it waits for, else its creator.
    objBilled: q(`SELECT rowid AS r, json FROM objects WHERE ${BILLED} = ? AND tombstoned = ? AND rowid > ? ORDER BY rowid LIMIT ?`),
    objBilledCount: q(`SELECT COUNT(*) AS n, COUNT(trash_until) AS trash FROM objects WHERE ${BILLED} = ? AND tombstoned = 0`),
    objBilledOpen: q(`SELECT object_id, owner FROM objects WHERE ${BILLED} = ? AND tombstoned = 0 AND trash_until IS NULL LIMIT ?`),
    objErasedTrash: q(`SELECT object_id, owner FROM objects WHERE ${BILLED} = ? AND tombstoned = 0 AND trash_until > ? AND json_extract(json, '$.erase_for') IS NOT NULL ORDER BY trash_until LIMIT ?`),
    objErasedTrashCount: q(`SELECT COUNT(*) AS n FROM objects WHERE ${BILLED} = ? AND tombstoned = 0 AND trash_until > ? AND json_extract(json, '$.erase_for') IS NOT NULL`),
    objPage: q("SELECT object_id FROM objects WHERE object_id > ? ORDER BY object_id LIMIT ?"),
    objByOwner: q("SELECT json FROM objects WHERE owner = ? AND tombstoned = 0 AND object_id > ? ORDER BY object_id LIMIT ?"),
    objTrashDue: q("SELECT object_id FROM objects WHERE trash_until IS NOT NULL AND trash_until <= ? AND tombstoned = 0 ORDER BY trash_until LIMIT ?"),
    objCount: q("SELECT COUNT(*) AS n FROM objects"),
    docGet: q("SELECT json FROM person_docs WHERE kind = ? AND tip = ?"),
    docPut: q("INSERT INTO person_docs (kind, tip, json) VALUES (?, ?, ?) ON CONFLICT (kind, tip) DO UPDATE SET json = excluded.json"),
    docKeys: q("SELECT tip FROM person_docs WHERE kind = ? ORDER BY tip"),
    docDel: q("DELETE FROM person_docs WHERE kind = ? AND tip = ?"),
    tGet: q("SELECT owner, place_id, expires_at, kept_until, payer, root, bytes, revoked FROM tickets WHERE object_id = ?"),
    tPut: q("INSERT INTO tickets (object_id, owner, place_id, expires_at, kept_until, payer, root, bytes, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (object_id) DO UPDATE SET owner = excluded.owner, place_id = excluded.place_id, expires_at = excluded.expires_at, kept_until = excluded.kept_until, payer = excluded.payer, root = excluded.root, bytes = excluded.bytes, revoked = excluded.revoked"),
    tReserved: q("SELECT COALESCE(SUM(bytes), 0) AS n FROM tickets WHERE payer = ? AND expires_at >= ?"),
    tPending: q("SELECT COALESCE(SUM(bytes), 0) AS n FROM tickets WHERE payer IS NOT NULL AND owner = ? AND root = ? AND expires_at >= ?"),
    tRevoke: q("UPDATE tickets SET revoked = 1 WHERE payer IS NOT NULL AND owner = ? AND root = ? AND COALESCE(revoked, 0) = 0"),
    tDel: q("DELETE FROM tickets WHERE object_id = ?"),
    tCount: q("SELECT SUM(CASE WHEN expires_at >= ? THEN 1 ELSE 0 END) AS open, COUNT(*) AS kept FROM tickets WHERE owner = ? AND kept_until >= ?"),
    tPrune: q("DELETE FROM tickets WHERE kept_until < ?"),
    rGet: q("SELECT json FROM resources WHERE kind = ? AND id = ?"),
    rPut: q("INSERT INTO resources (kind, id, creator, parent, space_seq, json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (kind, id) DO UPDATE SET parent = excluded.parent, space_seq = excluded.space_seq, json = excluded.json"),
    rChildren: q("SELECT json FROM resources WHERE creator = ? AND parent IS ? AND (kind > ? OR (kind = ? AND id > ?)) ORDER BY kind, id LIMIT ?"),
    rChanges: q("SELECT json, space_seq FROM resources WHERE creator = ? AND space_seq > ? ORDER BY space_seq LIMIT ?"),
    rEvAdd: q("INSERT INTO resource_events (kind, id, seq, json) VALUES (?, ?, ?, ?)"),
    rEvPage: q("SELECT json FROM resource_events WHERE kind = ? AND id = ? AND seq > ? ORDER BY seq LIMIT ?"),
    rFolders: q("SELECT id FROM resources WHERE creator = ? AND parent = ? AND kind = 'folder'"),
    rScopeOf: q("SELECT scope FROM resources WHERE kind = 'folder' AND id = ?"),
    rKids: q("SELECT kind, id FROM resources WHERE creator = ? AND parent = ?"),
    rScopeGet: q("SELECT scope FROM resources WHERE kind = ? AND id = ?"),
    rMoveIn: q("UPDATE resources SET scope = ?, space_seq = ? WHERE kind = ? AND id = ?"),
    rScopeFiles: q("SELECT COUNT(*) AS n FROM resources WHERE scope = ? AND kind = 'file'"),
    rSetScope: q("UPDATE resources SET scope = ? WHERE kind = ? AND id = ?"),
    rScopeItems: q("SELECT json, space_seq FROM resources WHERE scope = ? AND space_seq > ? ORDER BY space_seq LIMIT ?"),
    rScopeCount: q("SELECT COUNT(*) AS n FROM resources WHERE scope = ?"),
    rOwnScopes: q("SELECT json FROM resources WHERE creator = ? AND kind = 'folder' AND scope = id AND id > ? ORDER BY id LIMIT ?"),
    smDel: q("DELETE FROM scope_members WHERE root = ?"),
    smAdd: q("INSERT INTO scope_members (tip, root, owner, status, role) VALUES (?, ?, ?, ?, ?)"),
    smGet: q("SELECT status, role, owner FROM scope_members WHERE tip = ? AND root = ?"),
    smOf: q("SELECT root, owner, status, role FROM scope_members WHERE tip = ? AND root > ? ORDER BY root LIMIT ?"),
    roGet: q("SELECT kind, id FROM resource_objects WHERE object_id = ?"),
    roAdd: q("INSERT INTO resource_objects (object_id, kind, id) VALUES (?, ?, ?)"),
    lGet: q("SELECT json FROM links WHERE id = ?"),
    lPut: q("INSERT INTO links (id, owner, object_id, expires_at, live, json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET live = excluded.live, json = excluded.json"),
    lByObject: q("SELECT json FROM links WHERE object_id = ? ORDER BY expires_at DESC LIMIT 100"),
    lLiveObject: q("SELECT COUNT(*) AS n FROM links WHERE object_id = ? AND live = 1 AND expires_at > ?"),
    lLiveOwner: q("SELECT COUNT(*) AS n FROM links WHERE owner = ? AND live = 1 AND expires_at > ?"),
    drGet: q("SELECT json FROM drop_requests WHERE id = ?"),
    drPut: q("INSERT INTO drop_requests (id, owner, expires_at, live, json) VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET live = excluded.live, json = excluded.json"),
    drOf: q("SELECT json FROM drop_requests WHERE owner = ? ORDER BY expires_at DESC LIMIT 200"),
    drLive: q("SELECT COUNT(*) AS n FROM drop_requests WHERE owner = ? AND live = 1 AND expires_at > ?"),
    cGet: q("SELECT json FROM comments WHERE id = ?"),
    cPut: q("INSERT INTO comments (id, object_id, by_tip, at, parent, removed, json) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET removed = excluded.removed, json = excluded.json"),
    cByObject: q("SELECT json FROM comments WHERE object_id = ? ORDER BY at, id LIMIT ?"),
    cPage: q("SELECT json FROM comments WHERE object_id = ? AND removed <= ? ORDER BY at DESC, id DESC LIMIT ?"),
    cPageBefore: q("SELECT json FROM comments WHERE object_id = ? AND removed <= ? AND (at < ? OR (at = ? AND id < ?)) ORDER BY at DESC, id DESC LIMIT ?"),
    cOrphans: q("DELETE FROM comments WHERE NOT EXISTS (SELECT 1 FROM objects o WHERE o.object_id = comments.object_id AND o.tombstoned = 0)"),
    cPrune: q("DELETE FROM comments WHERE id IN (SELECT id FROM comments WHERE object_id = ? AND removed = 1 ORDER BY at DESC, id DESC LIMIT -1 OFFSET ?)"),
    cLive: q("SELECT COUNT(*) AS n FROM comments WHERE object_id = ? AND removed = 0"),
    cAll: q("SELECT COUNT(*) AS n FROM comments WHERE object_id = ?"),
    cRemoved: q("SELECT COUNT(*) AS n FROM comments WHERE object_id = ? AND removed = 1"),
    cReplies: q("SELECT json FROM comments WHERE parent = ?"),
    cDropObject: q("DELETE FROM comments WHERE object_id = ?"),
    duGet: q("SELECT json FROM drop_uploads WHERE object_id = ?"),
    duPut: q("INSERT INTO drop_uploads (object_id, request_id, owner, state, at, json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (object_id) DO UPDATE SET state = excluded.state, at = excluded.at, json = excluded.json"),
    duOfReq: q("SELECT json FROM drop_uploads WHERE request_id = ? AND state IN ('reserved', 'waiting', 'accepted')"),
    duWaiting: q("SELECT json FROM drop_uploads WHERE owner = ? AND state = 'waiting' AND at > ? ORDER BY at DESC LIMIT 500"),
    kvGet: q("SELECT json FROM kv WHERE k = ?"),
    kvPut: q("INSERT INTO kv (k, json) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET json = excluded.json"),
  };
  const tx = (fn) => { db.exec("BEGIN IMMEDIATE"); try { const r = fn(); db.exec("COMMIT"); return r; } catch (e) { db.exec("ROLLBACK"); throw e; } };
  const objectRow = (o) => [o.object_id, o.owner, o.tombstoned ? 1 : 0, !o.tombstoned && Number.isSafeInteger(o.state?.trash?.until) ? o.state.trash.until : null, JSON.stringify(o), o.payer && o.payer !== o.owner ? o.payer : null, !o.tombstoned && o.payer_pending ? o.payer_pending : null, o.payer_root ?? null, Number.isSafeInteger(o.charge) ? o.charge : null];

  const repo = {
    db,
    objects: {
      get(id) { const r = st.objGet.get(String(id)); return r ? JSON.parse(r.json) : null; },
      put(o) { st.objPut.run(...objectRow(o)); },
      // One page of ids in id order: callers walk every file in bounded batches.
      page(after = "", limit = 1000) { return st.objPage.all(after, limit).map((r) => r.object_id); },
      *pages(limit = 1000) { let after = ""; for (;;) { const ids = st.objPage.all(after, limit).map((r) => r.object_id); if (!ids.length) return; yield ids; after = ids[ids.length - 1]; } },
      // Live files an account created, in pages (billing notices and orders).
      *byOwner(owner, limit = 500) { let after = ""; for (;;) { const rows = st.objByOwner.all(owner, after, limit).map((r) => JSON.parse(r.json)); if (!rows.length) return; yield rows; after = rows[rows.length - 1].object_id; } },
      // Payer uploads (SPEC section 19): bytes waiting to go into a folder, for a payer or for one
      // editor in one folder; bytes an editor added that the folder's owner pays for; and the
      // waiting files, in pages.
      pendingFor(payer) { return Number(st.objPendPayer.get(payer).n); },
      pendingOf(owner, root) { return Number(st.objPendEditor.get(owner, root).n); },
      billedFor(owner, root) { return Number(st.objBilledEditor.get(owner, root).n); },
      pendingCount() { return Number(st.objPendCount.get().n); },
      *pendingIds(limit = 500) { let after = ""; for (;;) { const ids = st.objPendIds.all(after, limit).map((r) => r.object_id); if (!ids.length) return; yield ids; after = ids[ids.length - 1]; } },
      // Live files billed to an account that another person created (SPEC section 19), in pages.
      *byPayer(payer, limit = 500) { let after = ""; for (;;) { const rows = st.objByPayer.all(payer, after, limit).map((r) => JSON.parse(r.json)); if (!rows.length) return; yield rows; after = rows[rows.length - 1].object_id; } },
      // Files billed to an account (SPEC section 24), read in pages because one record can be 30 KB.
      *billed(tip, tombstoned, limit = 100) { let after = 0; for (;;) { const rows = st.objBilled.all(tip, tombstoned ? 1 : 0, after, limit); if (!rows.length) return; yield rows.map((r) => JSON.parse(r.json)); after = rows[rows.length - 1].r; } },
      billedCount(tip) { const r = st.objBilledCount.get(tip); return { live: Number(r.n), trash: Number(r.trash) }; },
      billedOpen(tip, limit) { return st.objBilledOpen.all(tip, limit).map((r) => ({ object_id: r.object_id, owner: r.owner })); },
      // In Trash because of a request to delete the whole vault (erase_for), and until later than `after`.
      erasedTrash(tip, after, limit) { return { total: Number(st.objErasedTrashCount.get(tip, after).n), files: st.objErasedTrash.all(tip, after, limit).map((r) => ({ object_id: r.object_id, owner: r.owner })) }; },
      trashDue(t, limit = 500) { return st.objTrashDue.all(t, limit).map((r) => r.object_id); },
      count() { return st.objCount.get().n; },
    },
    docs: {
      get(kind, tip, dflt) { const r = st.docGet.get(kind, tip); return r ? JSON.parse(r.json) : dflt; },
      put(kind, tip, v) { st.docPut.run(kind, tip, JSON.stringify(v)); },
      del(kind, tip) { st.docDel.run(kind, tip); },
      keys(kind) { return st.docKeys.all(kind).map((r) => r.tip); },
    },
    tickets: {
      get(id) { const r = st.tGet.get(String(id)); return r ? { owner: r.owner, place_id: r.place_id, expires_at: r.expires_at, kept_until: r.kept_until, payer: r.payer ?? null, root: r.root ?? null, bytes: r.bytes ?? null, revoked: !!r.revoked } : null; },
      set(id, t) { st.tPut.run(String(id), t.owner, t.place_id, t.expires_at, t.kept_until, t.payer ?? null, t.root ?? null, t.bytes ?? null, t.revoked ? 1 : 0); },
      // Bytes reserved by payer tickets not yet registered, for a payer (since: tickets whose
      // upload window may still be open), or for one editor in one shared folder.
      reservedFor(payer, since) { return Number(st.tReserved.get(payer, since).n); },
      pendingOf(owner, root, since) { return Number(st.tPending.get(owner, root, since).n); },
      // An editor's open payer tickets for a shared folder, revoked when they stop being its editor.
      // A revoked ticket registers nothing, but its bytes stay reserved until its upload window
      // at the place closes, so revoking never makes room to fill again.
      revoke(owner, root) { return st.tRevoke.run(owner, root).changes; },
      del(id) { return st.tDel.run(String(id)).changes > 0; },
      counts(owner, t) { const r = st.tCount.get(t, owner, t); return { open: Number(r.open ?? 0), kept: Number(r.kept ?? 0) }; },
      prune(t) { st.tPrune.run(t); },
    },
    // Folders and logical files (SPEC section 18): current state indexed by owner and parent, and
    // each person's changes numbered (space_seq) so a device catches up from where it stopped.
    resources: {
      get(kind, id) { const r = st.rGet.get(kind, String(id)); return r ? JSON.parse(r.json) : null; },
      // The new state and its one event, together; space_seq is the person's next change number.
      // objects: stored files this change makes versions of; each belongs to one item only.
      // day: the person's change count and bytes for today, kept with the change.
      // The `creator` column holds the person whose folders hold the item: its creator, or the
      // shared folder's owner for an item an editor added (state.space, SPEC section 19), so a
      // folder lists, numbers and moves what editors added with everything else in it.
      commit(state, event, { objects = [], day = null, dayTip = state.creator } = {}) {
        const owner = state.space ?? state.creator;
        return tx(() => {
          const cur = repo.docs.get("space", owner, { seq: 0, items: 0 }); const n = cur.seq + 1;
          for (const oid of objects) st.roAdd.run(oid, state.kind, state.id);
          const before = st.rGet.get(state.kind, state.id);
          st.rPut.run(state.kind, state.id, owner, state.parent ?? null, n, JSON.stringify(state));
          st.rEvAdd.run(state.kind, state.id, state.seq, JSON.stringify(event));
          // The shared folder this item sits in: itself if it is shared, else its parent's. A
          // folder that changed places or was shared or unshared passes it to everything inside.
          const scope = state.kind === "folder" && state.scope ? state.id : state.parent ? (st.rScopeOf.get(state.parent)?.scope ?? null) : null;
          const was = before ? (st.rScopeGet.get(state.kind, state.id)?.scope ?? null) : null;
          st.rSetScope.run(scope, state.kind, state.id);
          // Everything inside gets the new shared folder and a new change number, so a device
          // reading changes after a number sees what moved in.
          let last = n;
          if (state.kind === "folder" && scope !== was) {
            const level = [state.id];
            while (level.length) for (const k of st.rKids.all(owner, level.shift())) { st.rMoveIn.run(scope, ++last, k.kind, k.id); if (k.kind === "folder") level.push(k.id); }
          }
          if (state.kind === "folder") {
            st.smDel.run(state.id);
            for (const [tip, m] of Object.entries(state.scope?.members ?? {})) st.smAdd.run(tip, state.id, owner, m.status, m.role);
          }
          repo.docs.put("space", owner, { seq: last, items: (cur.items ?? 0) + (state.seq === 1 ? 1 : 0) });
          // The daily count belongs to whoever made the change (a member accepting is not the creator).
          if (day) repo.docs.put("res-day", dayTip, day);
          return n;
        });
      },
      space(creator) { return repo.docs.get("space", creator, { seq: 0, items: 0 }); },
      // Shared folders: which one an item sits in, who belongs, and a folder's items in change order.
      scopeOf(kind, id) { return st.rScopeGet.get(kind, String(id))?.scope ?? null; },
      scopeFiles(root) { return st.rScopeFiles.get(root).n; },
      member(tip, root) { const r = st.smGet.get(tip, root); return r ? { status: r.status, role: r.role, owner: r.owner } : null; },
      // One page of the shared folders a person was invited to or belongs to, in folder id order.
      memberships(tip, after = "", limit = 500) { return st.smOf.all(tip, after ?? "", clamp(limit, 1000)).map((r) => ({ root: r.root, owner: r.owner, status: r.status, role: r.role })); },
      scopeItems(root, after = 0, limit = 500) { return st.rScopeItems.all(root, after, clamp(limit, 1000)).map((r) => ({ space_seq: r.space_seq, state: JSON.parse(r.json) })); },
      scopeCount(root) { return st.rScopeCount.get(root).n; },
      // One page of the folders a person shares, in folder id order.
      ownScopes(owner, after = "", limit = 500) { return st.rOwnScopes.all(owner, after ?? "", clamp(limit, 1000)).map((r) => JSON.parse(r.json)); },
      objectItem(oid) { const r = st.roGet.get(String(oid)); return r ? { kind: r.kind, id: r.id } : null; },
      // Folder ids directly inside a folder: the height of a subtree being moved.
      folderIds(creator, parent) { return st.rFolders.all(creator, parent).map((r) => r.id); },
      // One page of what a folder holds (parent null: the top level), in kind and id order.
      children(creator, parent, { after = null, limit = 200 } = {}) {
        const [ak, ai] = after ? after.split(":") : ["", ""];
        return st.rChildren.all(creator, parent ?? null, ak, ak, ai, clamp(limit, 500)).map((r) => JSON.parse(r.json));
      },
      changes(creator, after = 0, limit = 500) { return st.rChanges.all(creator, after, clamp(limit, 1000)).map((r) => ({ space_seq: r.space_seq, state: JSON.parse(r.json) })); },
      events(kind, id, after = 0, limit = 200) { return st.rEvPage.all(kind, String(id), after, clamp(limit, 500)).map((r) => JSON.parse(r.json)); },
    },
    // Share links (SPEC section 20): live means not revoked, not used up and not disabled.
    links: {
      get(id) { const r = st.lGet.get(String(id)); return r ? JSON.parse(r.json) : null; },
      put(l) { st.lPut.run(l.id, l.owner, l.object_id, l.expires_at, l.revoked_at || l.disabled_at || (l.max_downloads != null && l.downloads >= l.max_downloads) ? 0 : 1, JSON.stringify(l)); },
      byObject(oid) { return st.lByObject.all(String(oid)).map((r) => JSON.parse(r.json)); },
      liveForObject(oid, t) { return st.lLiveObject.get(String(oid), t).n; },
      liveForOwner(owner, t) { return st.lLiveOwner.get(owner, t).n; },
      revokeAll(owner, t) { for (const r of db.prepare("SELECT json FROM links WHERE owner = ? AND live = 1").all(owner)) repo.links.put({ ...JSON.parse(r.json), revoked_at: t }); },
    },
    // Request links (SPEC section 22) and the uploads made through them.
    drops: {
      getRequest(id) { const r = st.drGet.get(String(id)); return r ? JSON.parse(r.json) : null; },
      putRequest(d) { st.drPut.run(d.id, d.owner, d.expires_at, d.revoked_at || d.disabled_at ? 0 : 1, JSON.stringify(d)); },
      requestsOf(owner) { return st.drOf.all(owner).map((r) => JSON.parse(r.json)); },
      revokeAll(owner, t) { for (const r of db.prepare("SELECT json FROM drop_requests WHERE owner = ? AND live = 1").all(owner)) repo.drops.putRequest({ ...JSON.parse(r.json), revoked_at: t }); },
      liveRequests(owner, t) { return st.drLive.get(owner, t).n; },
      getUpload(oid) { const r = st.duGet.get(String(oid)); return r ? JSON.parse(r.json) : null; },
      putUpload(u) { st.duPut.run(u.object_id, u.request_id, u.owner, u.state, u.at, JSON.stringify(u)); },
      countingFor(reqId) { return st.duOfReq.all(String(reqId)).map((r) => JSON.parse(r.json)); },
      waitingFor(owner, since) { return st.duWaiting.all(owner, since).map((r) => JSON.parse(r.json)); },
    },
    // Comments on files (SPEC section 23): sealed text, who and when.
    comments: {
      get(id) { const r = st.cGet.get(String(id)); return r ? JSON.parse(r.json) : null; },
      put(c) { st.cPut.run(c.id, c.object_id, c.by, c.at, c.parent ?? null, c.removed_at != null ? 1 : 0, JSON.stringify(c)); },
      byObject(oid, limit = 5000) { return st.cByObject.all(String(oid), limit).map((r) => JSON.parse(r.json)); },
      // Newest first, before a cursor { at, id } if given.
      // Live comments only, unless removed: true.
      page(oid, limit, before = null, { removed = false } = {}) { const r = removed ? 1 : 0; return (before ? st.cPageBefore.all(String(oid), r, before.at, before.at, before.id, limit) : st.cPage.all(String(oid), r, limit)).map((x) => JSON.parse(x.json)); },
      // Comments whose file is deleted for good or not kept here.
      sweepOrphans() { return st.cOrphans.run().changes; },
      pruneRemoved(oid, keep) { return st.cPrune.run(String(oid), keep).changes; },
      liveForObject(oid) { return st.cLive.get(String(oid)).n; },
      allForObject(oid) { return st.cAll.get(String(oid)).n; },
      removedForObject(oid) { return st.cRemoved.get(String(oid)).n; },
      replies(id) { return st.cReplies.all(String(id)).map((r) => JSON.parse(r.json)); },
      dropObject(oid) { return st.cDropObject.run(String(oid)).changes; },
    },
    kv: {
      get(k, dflt) { const r = st.kvGet.get(k); return r ? JSON.parse(r.json) : dflt; },
      put(k, v) { st.kvPut.run(k, JSON.stringify(v)); },
    },
    tx,
    // A deleted vault (SPEC section 24): everything kept here about it goes, inside the caller's
    // transaction. Each file leaves only its random id, marked deleted, so it can never be
    // registered again. Files and folders other people own keep their own records.
    eraseAccount(tip, objectIds, t) {
      const run = (sql, ...a) => db.prepare(sql).run(...a);
      const perFile = ["comments", "links", "resource_objects"].map((x) => db.prepare(`DELETE FROM ${x} WHERE object_id = ?`));
      for (const id of objectIds) {
        for (const x of perFile) x.run(id);
        repo.objects.put({ object_id: id, owner: "erased", tombstoned: true, erased_at: t, copies: [], events: [] });
      }
      // Comments they wrote on other people's files keep their place, without words or name, and
      // comments they removed there no longer say who removed them.
      const blank = (c) => ({ ...c, removal: undefined, removed_by: null });
      for (const r of db.prepare("SELECT json FROM comments WHERE by_tip = ?").all(tip)) { const c = JSON.parse(r.json); repo.comments.put({ ...blank(c), by: "erased", statement: null, device_cert: null, removed_at: c.removed_at ?? t }); }
      run("UPDATE comments SET by_tip = 'erased' WHERE by_tip = ?", tip);
      for (const r of db.prepare("SELECT json FROM comments WHERE removed = 1 AND instr(json, ?) > 0").all(tip)) { const c = JSON.parse(r.json); if (c.removed_by === tip) repo.comments.put(blank(c)); }
      run("DELETE FROM tickets WHERE owner = ? OR payer = ?", tip, tip);
      run("DELETE FROM links WHERE owner = ?", tip);
      run("DELETE FROM drop_uploads WHERE owner = ?", tip); run("DELETE FROM drop_requests WHERE owner = ?", tip);
      const perItem = ["resource_events", "resource_objects"].map((x) => db.prepare(`DELETE FROM ${x} WHERE kind = ? AND id = ?`));
      for (const { kind, id } of db.prepare("SELECT kind, id FROM resources WHERE creator = ?").all(tip)) {
        for (const x of perItem) x.run(kind, id);
        // "}" is the character after "|", so this is every "<folder>|<person>" key.
        if (kind === "folder") { run("DELETE FROM scope_members WHERE root = ?", id); run("DELETE FROM person_docs WHERE kind = 'scope-mseq' AND tip = ?", id); run("DELETE FROM person_docs WHERE kind = 'editor-items' AND tip >= ? AND tip < ?", id + "|", id + "}"); }
      }
      run("DELETE FROM resources WHERE creator = ?", tip);
      run("DELETE FROM person_docs WHERE kind = 'editor-items' AND substr(tip, -length(?)) = ?", "|" + tip, "|" + tip);
      for (const kind of ["prefs", "shares-sent", "shares-received", "comment-adds", "invites-received", "res-day", "space", "link-bytes"]) st.docDel.run(kind, tip);
      st.docDel.run("notices-h", noticeHash(tip));
    },
    // The same for the files an earlier version kept its records in, which stay on disk after the
    // import. Safe to repeat.
    eraseLegacy(tip, objectIds) {
      if (existsSync(join(dir, "objects"))) for (const id of objectIds) rmSync(join(dir, "objects", safeName(id) + ".json"), { force: true });
      rmSync(join(dir, "notices", noticeHash(tip) + ".json"), { force: true });
      const edit = (name, fn) => { const f = join(dir, name); if (!existsSync(f)) return; const v = JSON.parse(readFileSync(f, "utf8")); if (fn(v)) { const tmp = f + ".tmp"; writeFileSync(tmp, JSON.stringify(v)); renameSync(tmp, f); } };
      const drop = (o, k) => !!o && Object.hasOwn(o, k) && delete o[k];
      edit("tickets.json", (v) => { let n = 0; for (const [k, x] of Object.entries(v)) if (x?.owner === tip) { delete v[k]; n++; } return n; });
      edit("sharing-prefs.json", (v) => drop(v, tip));
      edit("shares.json", (v) => [drop(v.sent, tip), drop(v.received, tip)].some(Boolean));
      edit("hold-notices.json", (v) => { let n = 0; for (const k of Object.keys(v)) if (k.startsWith(tip + "|")) { delete v[k]; n++; } return n; });
    },
    // Deleted rows leave the write-ahead file too (secure_delete already blanks their pages).
    compact() { try { db.exec("PRAGMA wal_checkpoint(TRUNCATE)"); } catch {} },
    close() { db.close(); },
  };
  importLegacy(dir, repo);
  return repo;
}

// One-time import of what earlier versions kept in JSON files. Idempotent: it runs only while the
// database has never been filled, and every file it reads stays where it is.
function importLegacy(dir, repo) {
  const again = repo.kv.get("exported", null);
  if (repo.kv.get("imported_v1", null) && !again) return;
  let skipped = 0;
  repo.tx(() => {
    // After a rollback the earlier version ran last, from the files exportLegacy wrote: its files
    // hold every record, so they replace what this database had for the kinds it knows.
    if (again) { repo.db.exec("DELETE FROM objects; DELETE FROM tickets; DELETE FROM person_docs WHERE kind IN ('notices-h', 'prefs', 'shares-sent', 'shares-received'); DELETE FROM kv WHERE k IN ('ops', 'hold-notices', 'exported')"); }
    const od = join(dir, "objects");
    if (existsSync(od)) for (const f of readdirSync(od)) {
      if (!f.endsWith(".json")) continue;
      const o = readJson(join(od, f), null); if (!o) skipped++; if (o?.object_id && o.owner) repo.db.prepare("INSERT OR IGNORE INTO objects (object_id, owner, tombstoned, trash_until, json) VALUES (?, ?, ?, ?, ?)").run(o.object_id, o.owner, o.tombstoned ? 1 : 0, !o.tombstoned && Number.isSafeInteger(o.state?.trash?.until) ? o.state.trash.until : null, JSON.stringify(o));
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
    repo.kv.put("imported_v1", { at: Date.now(), skipped });
  });
  if (skipped) console.error(`audit store: ${skipped} file records could not be read and were not imported`);
}

// Before rolling back to a version that reads JSON files: write every record those versions read,
// then mark the database so this version imports them again on its next start.
export function exportLegacy(dir, repo) {
  const put = (f, v) => { const t = f + ".tmp"; writeFileSync(t, JSON.stringify(v)); const fd = openSync(t, "r"); fsyncSync(fd); closeSync(fd); renameSync(t, f); };
  mkdirSync(join(dir, "objects"), { recursive: true }); mkdirSync(join(dir, "notices"), { recursive: true });
  let n = 0;
  for (const ids of repo.objects.pages(1000)) for (const id of ids) { put(join(dir, "objects", safeName(id) + ".json"), repo.objects.get(id)); n++; }
  const docs = (kind) => repo.db.prepare("SELECT tip, json FROM person_docs WHERE kind = ?").all(kind);
  for (const r of docs("notices-h")) put(join(dir, "notices", r.tip + ".json"), JSON.parse(r.json));
  const tickets = {}; for (const r of repo.db.prepare("SELECT * FROM tickets").all()) tickets[r.object_id] = { owner: r.owner, place_id: r.place_id, expires_at: r.expires_at, kept_until: r.kept_until };
  put(join(dir, "tickets.json"), tickets);
  put(join(dir, "sharing-prefs.json"), Object.fromEntries(docs("prefs").map((r) => [r.tip, JSON.parse(r.json)])));
  put(join(dir, "shares.json"), { sent: Object.fromEntries(docs("shares-sent").map((r) => [r.tip, JSON.parse(r.json)])), received: Object.fromEntries(docs("shares-received").map((r) => [r.tip, JSON.parse(r.json)])) });
  const ops = repo.kv.get("ops", null); if (ops) put(join(dir, "ops.json"), ops);
  const hold = repo.kv.get("hold-notices", null); if (hold) put(join(dir, "hold-notices.json"), hold);
  repo.kv.put("exported", { at: Date.now(), objects: n });
  return { objects: n };
}
export const noticeHash = (tip) => createHash("sha256").update(tip).digest("hex");
