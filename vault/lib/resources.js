// Folders and logical files (SPEC section 18). A logical file keeps one identity across its
// versions; each version is an ordinary stored file (an object). A folder holds folders and
// logical files. Names and every other description are sealed on the device (lib/resource-crypto.js);
// servers see opaque ids, the parent of each item, version ids, sizes and times, never a name.
//
// Every change is signed by the creator's device and put in order by the audit service, like a
// file's history (lib/state.js). This module is pure: it checks what a change does against the
// state before it. Signatures, object ownership and the folder graph (parents exist, no cycles)
// are checked by the caller, which holds the other records.
import { canon, b64, sha256 } from "./util.js";

export const RES_KINDS = new Set(["folder", "file"]);
export const RES_ID_RE = /^[A-Za-z0-9_-]{22}$/;          // 16 random bytes, base64url
export const OBJ_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
export const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;
export const MAX_RES_LOG = 4096;                          // changes kept per folder or file
export const MAX_VERSIONS = 1000;                         // versions listed per logical file
export const MAX_DEPTH = 64;                              // nested folders
export const MAX_SEALED = 1500;                           // a sealed name or key wrap, base64url chars
export const RES_ITEMS_MAX = 200000;                      // folders and logical files per person
export const RES_DAY_CHANGES = 20000;                     // changes per person per UTC day
export const RES_DAY_BYTES = 256 * 2 ** 20;               // bytes of changes kept per person per UTC day
export const RES_TRASH_MS = 30 * 86400e3;                 // as files (SPEC section 13a)

export class ResourceError extends Error { constructor(msg) { super(msg); this.status = 400; } }
const bad = (msg) => { throw new ResourceError(msg); };
const sealedOk = (x) => x != null && typeof x === "object" && typeof x.iv === "string" && typeof x.ct === "string" && x.iv.length <= 32 && x.ct.length <= MAX_SEALED && Object.keys(x).every((k) => ["iv", "ct", "v"].includes(k));

export async function resStartHash(kind, id) { return b64(await sha256(`tip-vault resource start v1|${kind}|${id}`)); }
export async function resChangeHash(change) { return b64(await sha256("tip-vault resource change v1|" + canon(change))); }

export async function initialResource(kind, id, creator) {
  if (!RES_KINDS.has(kind) || !RES_ID_RE.test(id ?? "") || !TIP_ID_RE.test(creator ?? "")) bad("bad resource");
  return { kind, id, creator, seq: 0, head: await resStartHash(kind, id), parent: null, name: null, key: null, created_at: null, trash: null, versions: [], current: null };
}

// Apply one change. objectOk(object_id) answers whether the creator may point a version at that
// stored file (it exists, the creator stored it, it is not deleted); the caller supplies it.
export async function applyResource(st, change, { objectOk = null } = {}) {
  const b = change?.body;
  if (!b || b.t !== "tip-vault-resource-change" || b.v !== 1) bad("not a resource change");
  if (b.kind !== st.kind || b.id !== st.id) bad("change is for another item");
  if (b.seq !== st.seq + 1 || b.prev !== st.head) bad("change is out of order");
  if (!Number.isSafeInteger(b.at)) bad("bad time");
  // Private folders and files: only their creator changes them. Shared folders (phase 3) add
  // members through a folder's access scope.
  if (b.by !== st.creator) bad("only the creator can change this");
  if (!Array.isArray(b.ops) || !b.ops.length || b.ops.length > 8) bad("bad operation list");
  if (st.seq + 1 > MAX_RES_LOG) bad("this item has too many changes");
  // One sealed name per change at most, so a change stays small.
  if (b.ops.filter((x) => x?.op === "create" || x?.op === "rename").length > 1) bad("one name per change");
  const s = structuredClone(st);
  for (const op of b.ops) {
    if (st.seq === 0 && op?.op !== "create") bad("an item starts with create");
    if (st.seq > 0 && op?.op === "create") bad("already created");
    // In Trash an item can be renamed, moved or restored, until its Trash date.
    if (s.trash) {
      if (b.at >= s.trash.until) bad("this item left the Trash");
      if (!["restore", "rename", "move"].includes(op?.op)) bad("restore it from Trash first");
    }
    switch (op?.op) {
      case "create": {
        if (b.ops.length > 2) bad("create stands nearly alone");
        if (op.parent != null && !RES_ID_RE.test(op.parent)) bad("bad parent");
        if (!sealedOk(op.name)) bad("bad name");
        if (!sealedOk(op.key)) bad("bad key wrap");
        s.parent = op.parent ?? null; s.name = op.name; s.key = op.key; s.created_at = b.at;
        if (st.kind === "file") {
          if (!OBJ_ID_RE.test(op.object_id ?? "")) bad("a file starts with its first version");
          if (objectOk && !(await objectOk(op.object_id))) bad("that stored file cannot be used");
          s.versions = [{ object_id: op.object_id, at: b.at, seq: b.seq }]; s.current = op.object_id;
        }
        break;
      }
      case "rename": { if (!sealedOk(op.name)) bad("bad name"); s.name = op.name; break; }
      case "move": {
        if (op.parent != null && !RES_ID_RE.test(op.parent)) bad("bad parent");
        if (op.parent === s.id) bad("a folder cannot hold itself");
        s.parent = op.parent ?? null; break;
      }
      case "version-add": {
        if (st.kind !== "file") bad("only files have versions");
        if (!OBJ_ID_RE.test(op.object_id ?? "")) bad("bad version");
        if (s.versions.some((v) => v.object_id === op.object_id)) bad("that version is already here");
        if (s.versions.length >= MAX_VERSIONS) bad("this file has as many versions as it can keep");
        if (objectOk && !(await objectOk(op.object_id))) bad("that stored file cannot be used");
        s.versions.push({ object_id: op.object_id, at: b.at, seq: b.seq }); s.current = op.object_id; break;
      }
      case "version-select": {
        // Restore an older version: it becomes current again; nothing is removed.
        if (st.kind !== "file") bad("only files have versions");
        if (!s.versions.some((v) => v.object_id === op.object_id)) bad("that version is not one of this file's");
        if (objectOk && !(await objectOk(op.object_id))) bad("that version is in Trash or deleted");
        s.current = op.object_id; break;
      }
      case "trash": { if (s.trash) bad("already in Trash"); s.trash = { at: b.at, seq: b.seq, until: b.at + RES_TRASH_MS }; break; }
      case "restore": { if (!s.trash) bad("not in Trash"); if (b.at >= s.trash.until) bad("this item left the Trash"); s.trash = null; break; }
      default: bad("unknown operation");
    }
  }
  s.seq = b.seq; s.head = await resChangeHash(change);
  return s;
}

// The state of an item at a moment, from its ordered history: used for point-in-time restore.
// The history holds the item's own changes; versions at that moment are those added by then.
export async function resourceAt(kind, id, creator, log, at) {
  let s = await initialResource(kind, id, creator);
  for (const e of log) { if (e.change.body.at > at) break; s = await applyResource(s, e.change); }
  return s;
}

// What a list shows: never the history, only the current state.
export const resourceSummary = (s) => ({ kind: s.kind, id: s.id, creator: s.creator, seq: s.seq, head: s.head, parent: s.parent, name: s.name, key: s.key, created_at: s.created_at, trash: s.trash, current: s.current, versions: s.versions.length, ...(s.kind === "file" ? { current_at: s.versions.find((v) => v.object_id === s.current)?.at ?? null, version_list: s.versions.map((v) => ({ object_id: v.object_id, at: v.at })) } : {}) });
