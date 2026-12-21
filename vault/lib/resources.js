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
export const MAX_MEMBERS = 256;                           // people a shared folder is shared with
export const MAX_INVITES_RECEIVED = 20;                   // folder invitations one person receives a day
export const MAX_ENVELOPE = 4096;                         // a post-quantum key envelope, base64url chars
export const MEMBER_ROLES = new Set(["viewer"]);          // what a member may do (SPEC section 19)
// Changes a member signs on a shared folder they were invited to: about themselves only.
export const MEMBER_OPS = new Set(["member-accept", "member-leave"]);
export const RES_TRASH_MS = 30 * 86400e3;                 // as files (SPEC section 13a)

export class ResourceError extends Error { constructor(msg) { super(msg); this.status = 400; } }
const bad = (msg) => { throw new ResourceError(msg); };
const envelopeOk = (x) => x != null && typeof x === "object" && typeof x.kem === "string" && typeof x.iv === "string" && typeof x.ct === "string" && x.kem.length + x.ct.length <= MAX_ENVELOPE && x.iv.length <= 32 && Object.keys(x).every((k) => ["kem", "iv", "ct", "v"].includes(k));
const skeyOk = (x) => sealedOk({ iv: x?.iv, ct: x?.ct }) && RES_ID_RE.test(x?.root ?? "") && Number.isSafeInteger(x?.epoch) && x.epoch >= 1 && Object.keys(x).every((k) => ["iv", "ct", "v", "root", "epoch"].includes(k));
const sealedOk = (x) => x != null && typeof x === "object" && typeof x.iv === "string" && typeof x.ct === "string" && x.iv.length <= 32 && x.ct.length <= MAX_SEALED && Object.keys(x).every((k) => ["iv", "ct", "v"].includes(k));

export async function resStartHash(kind, id) { return b64(await sha256(`tip-vault resource start v1|${kind}|${id}`)); }
export async function resChangeHash(change) { return b64(await sha256("tip-vault resource change v1|" + canon(change))); }

export async function initialResource(kind, id, creator) {
  if (!RES_KINDS.has(kind) || !RES_ID_RE.test(id ?? "") || !TIP_ID_RE.test(creator ?? "")) bad("bad resource");
  return { kind, id, creator, seq: 0, head: await resStartHash(kind, id), parent: null, name: null, key: null, created_at: null, trash: null, versions: [], current: null, scope: null, skey: null };
}

// Apply one change. objectOk(object_id) answers whether the creator may point a version at that
// stored file (it exists, the creator stored it, it is not deleted); the caller supplies it.
export async function applyResource(st, change, { objectOk = null } = {}) {
  const b = change?.body;
  if (!b || b.t !== "tip-vault-resource-change" || b.v !== 1) bad("not a resource change");
  if (b.kind !== st.kind || b.id !== st.id) bad("change is for another item");
  if (b.seq !== st.seq + 1 || b.prev !== st.head) bad("change is out of order");
  if (!Number.isSafeInteger(b.at)) bad("bad time");
  if (!Array.isArray(b.ops) || !b.ops.length || b.ops.length > 8) bad("bad operation list");
  // Only the creator changes a folder or file. A person invited to a shared folder signs one
  // change at a time about themselves: accepting the invitation or leaving.
  if (b.by !== st.creator) {
    if (b.ops.length !== 1 || !MEMBER_OPS.has(b.ops[0]?.op)) bad("only the creator can change this");
    if (!st.scope?.members?.[b.by]) bad("you are not invited to this folder");
  } else if (b.ops.some((x) => MEMBER_OPS.has(x?.op))) bad("the creator does not accept their own folder");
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
      if (!["restore", "rename", "move", "member-leave", "member-remove", "share-close"].includes(op?.op)) bad("restore it from Trash first");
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
      // ---- shared folders (SPEC section 19). The folder's scope key is wrapped to its creator
      // (owner_wrap, under their owner key) and to each member (an X-Wing envelope to their
      // sharing key). Items inside carry their own key wrapped under the scope key (skey).
      case "share-open": {
        if (st.kind !== "folder") bad("only folders are shared");
        if (s.scope) bad("already shared");
        if (!sealedOk(op.owner_wrap)) bad("bad key wrap");
        // Sharing again gets a new key with a higher epoch, so wraps under the old key are redone.
        if (b.ops.some((x) => x?.op !== "share-open" && x?.op !== "scope-wrap")) bad("share a folder in a change of its own");
        s.scope = { epoch: (s.last_epoch ?? 0) + 1, owner_wrap: op.owner_wrap, opened_at: b.at, members: {} }; break;
      }
      case "share-close": { if (!s.scope) bad("not shared"); s.last_epoch = s.scope.epoch; s.scope = null; break; }
      case "member-invite": {
        if (!s.scope) bad("share the folder first");
        if (!TIP_ID_RE.test(op.to ?? "") || op.to === s.creator) bad("bad person");
        if (!MEMBER_ROLES.has(op.role)) bad("bad role");
        if (!envelopeOk(op.wrap)) bad("bad key envelope");
        const m = s.scope.members[op.to];
        if (m) bad(m.status === "accepted" ? "already a member" : "already invited");
        if (Object.keys(s.scope.members).length >= MAX_MEMBERS) bad("this folder is shared with as many people as it can be");
        s.scope.members[op.to] = { role: op.role, status: "invited", by: b.by, at: b.at, epoch: s.scope.epoch, wrap: op.wrap }; break;
      }
      case "member-remove": {
        if (!s.scope?.members?.[op.to]) bad("not a member");
        delete s.scope.members[op.to]; break;
      }
      case "member-accept": {
        const m = s.scope.members[b.by];
        if (m.status !== "invited") bad("already accepted");
        // Acceptance covers what the folder holds now and what is added later (the invitation says so).
        if (op.future !== true) bad("accepting a shared folder covers what is added later");
        m.status = "accepted"; m.accepted_at = b.at; break;
      }
      case "member-leave": { delete s.scope.members[b.by]; break; }
      case "scope-wrap": {
        if (!skeyOk(op.skey)) bad("bad key wrap");
        s.skey = op.skey; break;
      }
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
// viewer: who asks. The creator sees every member and wrap; a member sees the member list and
// only their own envelope, and never the creator's own key wraps.
export const scopeView = (scope, viewer, creator) => !scope ? null : viewer === creator ? scope : { epoch: scope.epoch, opened_at: scope.opened_at, members: Object.fromEntries(Object.entries(scope.members).map(([t, m]) => [t, t === viewer ? m : { role: m.role, status: m.status, at: m.at }])) };
export const resourceSummary = (s, viewer = s.creator) => ({ kind: s.kind, id: s.id, creator: s.creator, seq: s.seq, last_epoch: s.last_epoch ?? null, head: s.head, parent: s.parent, name: s.name, key: viewer === s.creator ? s.key : null, created_at: s.created_at, trash: s.trash, current: s.current, versions: s.versions.length, scope: scopeView(s.scope ?? null, viewer, s.creator), skey: s.skey ?? null, ...(s.kind === "file" ? { current_at: s.versions.find((v) => v.object_id === s.current)?.at ?? null, version_list: s.versions.map((v) => ({ object_id: v.object_id, at: v.at })) } : {}) });
