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
export const MEMBER_ROLES = new Set(["viewer", "editor"]); // what a member may do (SPEC section 19)
// Changes a member signs on a shared folder they were invited to: about themselves only.
export const MEMBER_OPS = new Set(["member-accept", "member-leave"]);
// What an editor of a shared folder may change on an item inside it that is not theirs to own
// (SPEC section 19). Trash and restore only on an item they added themselves.
export const EDITOR_OPS = new Set(["rename", "move", "version-add", "version-select", "scope-wrap", "trash", "restore"]);
export const MAX_GONE = 1024;                             // people who left a shared folder, kept so their file shares are taken back
// Changes that only take people out of a shared folder or give it a new key. They never count
// toward MAX_RES_LOG, so its owner can always remove someone; they are bounded by invitations,
// which do count, and by the daily change limits.
export const UNCAPPED_OPS = new Set(["member-remove", "member-leave", "scope-rotate", "owner-wrap", "share-close"]);
export const RES_TRASH_MS = 30 * 86400e3;                 // as files (SPEC section 13a)

export class ResourceError extends Error { constructor(msg) { super(msg); this.status = 400; } }
const bad = (msg) => { throw new ResourceError(msg); };
const envelopeOk = (x) => x != null && typeof x === "object" && typeof x.kem === "string" && typeof x.iv === "string" && typeof x.ct === "string" && x.kem.length + x.ct.length <= MAX_ENVELOPE && x.iv.length <= 32 && Object.keys(x).every((k) => ["kem", "iv", "ct", "v"].includes(k));
const limitOk = (x) => x === undefined || x === null || (Number.isSafeInteger(x) && x >= 0);
const chainOk = (x) => sealedOk(x) && x.ct.length <= 128;
const skeyOk = (x) => sealedOk({ iv: x?.iv, ct: x?.ct }) && RES_ID_RE.test(x?.root ?? "") && Number.isSafeInteger(x?.epoch) && x.epoch >= 1 && Object.keys(x).every((k) => ["iv", "ct", "v", "root", "epoch"].includes(k));
const sealedOk = (x) => x != null && typeof x === "object" && typeof x.iv === "string" && typeof x.ct === "string" && x.iv.length <= 32 && x.ct.length <= MAX_SEALED && Object.keys(x).every((k) => ["iv", "ct", "v"].includes(k));

export async function resStartHash(kind, id) { return b64(await sha256(`tip-vault resource start v1|${kind}|${id}`)); }
export async function resChangeHash(change) { return b64(await sha256("tip-vault resource change v1|" + canon(change))); }

export async function initialResource(kind, id, creator) {
  if (!RES_KINDS.has(kind) || !RES_ID_RE.test(id ?? "") || !TIP_ID_RE.test(creator ?? "")) bad("bad resource");
  return { kind, id, creator, seq: 0, head: await resStartHash(kind, id), parent: null, name: null, key: null, created_at: null, trash: null, versions: [], current: null, scope: null, skey: null };
}

// The person whose folders hold an item: its creator, or, for an item an editor added inside a
// shared folder, the shared folder's owner (SPEC section 19).
export const ownerOf = (st) => st.space ?? st.creator;

// Apply one change. objectOk(object_id) answers whether the signer may point a version at that
// stored file (it exists, the signer stored it, it is not deleted); the caller supplies it.
// rights: what the caller found the signer may do. Left out, the signer is the item's owner
// (ownerOf), or a member signing their own accept or leave. "editor": an editor of the shared
// folder the item sits in, at this moment (checked by the audit service). "rotator": an editor
// making the new key a shared folder is waiting for. "replay": a history the audit service
// already put in order, replayed on a device (resourceAt); the signer must still be the item's
// creator, its owner, a member listed in the replayed history at that point, or someone
// signerOk(tip, at) accepts (an editor of the shared folder at that time). space: for a new
// item, the owner of the folders it goes into, when that is not its creator (an editor adding
// to a shared folder).
export async function applyResource(st, change, { objectOk = null, rights = null, space = null, signerOk = null } = {}) {
  const b = change?.body;
  if (!b || b.t !== "tip-vault-resource-change" || b.v !== 1) bad("not a resource change");
  if (b.kind !== st.kind || b.id !== st.id) bad("change is for another item");
  if (b.seq !== st.seq + 1 || b.prev !== st.head) bad("change is out of order");
  if (!Number.isSafeInteger(b.at)) bad("bad time");
  if (!Array.isArray(b.ops) || !b.ops.length || b.ops.length > 8) bad("bad operation list");
  // The item's owner changes a folder or file. An editor of the shared folder it sits in renames,
  // moves and adds versions; trash and restore are for the person who added it. A person invited
  // to a shared folder signs one change at a time about themselves: accepting or leaving.
  const owner = ownerOf(st);
  if (rights === "replay") {
    // What else was checked when it was taken (roles) stays with the audit service.
    if (b.by !== st.creator && b.by !== owner && !st.scope?.members?.[b.by] && !(signerOk && (await signerOk(b.by, b.at)))) bad("a change in this history was signed by someone who could not make it");
  } else if (b.by !== owner && rights === "rotator") {
    if (b.ops.length !== 1 || b.ops[0]?.op !== "scope-rotate" || b.ops[0].owner_wrap !== undefined || !st.scope?.rotation_pending) bad("an editor only makes a new key the folder is waiting for");
  } else if (b.by !== owner) {
    if (rights === "editor") {
      if (b.ops.some((x) => !EDITOR_OPS.has(x?.op))) bad("an editor cannot do that");
      if (b.ops.some((x) => x?.op === "trash") && b.by !== st.creator) bad("only the person who added it or the folder's owner can move it to Trash");
      // Restoring: whoever moved it to Trash, or the owner.
      if (b.ops.some((x) => x?.op === "restore") && (b.by !== st.creator || st.trash?.by !== b.by)) bad("only the person who moved it to Trash or the folder's owner can restore it");
      // An editor wraps only an item they added, or one with no folder wrap yet, and changes the
      // key of none but their own: a bad wrap from them could make someone else's item unreadable.
      if (b.ops.some((x) => x?.op === "scope-wrap") && b.by !== st.creator && st.skey) bad("an editor wraps only what they added");
      if (b.ops.some((x) => x?.op === "rename" && (x.key !== undefined || x.skey !== undefined)) && b.by !== st.creator) bad("only its creator or the folder's owner gives an item a new key");
    } else {
      if (b.ops.length !== 1 || !MEMBER_OPS.has(b.ops[0]?.op)) bad("only the creator can change this");
      if (!st.scope?.members?.[b.by]) bad("you are not invited to this folder");
    }
  } else if (b.ops.some((x) => MEMBER_OPS.has(x?.op))) bad("the creator does not accept their own folder");
  if (st.seq + 1 > MAX_RES_LOG && !b.ops.every((x) => UNCAPPED_OPS.has(x?.op))) bad("this item has too many changes");
  // One sealed name per change at most, so a change stays small.
  if (b.ops.filter((x) => x?.op === "create" || x?.op === "rename").length > 1) bad("one name per change");
  const s = structuredClone(st);
  // A new item's first change starts with create; a wrap under its shared folder's key may follow.
  if (st.seq === 0 && (b.ops[0]?.op !== "create" || b.ops.slice(1).some((x) => x?.op !== "scope-wrap"))) bad("an item starts with create");
  for (const op of b.ops) {
    if (st.seq > 0 && op?.op === "create") bad("already created");
    // In Trash an item can be renamed, moved or restored, until its Trash date.
    if (s.trash) {
      if (b.at >= s.trash.until) bad("this item left the Trash");
      if (!["restore", "rename", "move", "member-leave", "member-remove", "share-close", "scope-rotate"].includes(op?.op)) bad("restore it from Trash first");
    }
    switch (op?.op) {
      case "create": {
        if (b.ops.length > 2) bad("create stands nearly alone");
        if (op.parent != null && !RES_ID_RE.test(op.parent)) bad("bad parent");
        if (!sealedOk(op.name)) bad("bad name");
        if (!sealedOk(op.key)) bad("bad key wrap");
        s.parent = op.parent ?? null; s.name = op.name; s.key = op.key; s.created_at = b.at;
        if (space && space !== st.creator) { if (!TIP_ID_RE.test(space)) bad("bad owner"); s.space = space; }
        if (st.kind === "file") {
          if (!OBJ_ID_RE.test(op.object_id ?? "")) bad("a file starts with its first version");
          if (objectOk && !(await objectOk(op.object_id))) bad("that stored file cannot be used");
          s.versions = [{ object_id: op.object_id, at: b.at, seq: b.seq }]; s.current = op.object_id;
        }
        break;
      }
      case "rename": {
        // A new name may come with a new item key (after a member left a shared folder, so the
        // name is not sealed under a key they kept): a new folder wrap (skey) and, from the
        // creator, a new wrap under their owner key; from anyone else the creator's wrap goes
        // and the creator opens it through the folder.
        if (!sealedOk(op.name)) bad("bad name");
        if (op.key !== undefined || op.skey !== undefined) {
          if (!skeyOk(op.skey)) bad("a new item key needs its folder wrap");
          if (op.key === null) { if (b.by === st.creator) bad("bad key wrap"); }
          else if (!sealedOk(op.key) || b.by !== st.creator) bad("bad key wrap");
          s.key = op.key; s.skey = op.skey;
        }
        s.name = op.name; break;
      }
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
      case "trash": { if (s.trash) bad("already in Trash"); s.trash = { at: b.at, seq: b.seq, until: b.at + RES_TRASH_MS, by: b.by }; break; }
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
        s.scope = { epoch: (s.last_epoch ?? 0) + 1, owner_wrap: op.owner_wrap, opened_at: b.at, members: {} };
        // prev: the last key it had while shared, sealed under the new one, so the key chain
        // carries on and items wrapped before still open.
        // A folder stopped by an earlier release has no past: prev then seals its last key alone.
        if (op.prev !== undefined) {
          if ((!s.past && !s.last_epoch) || !chainOk(op.prev)) bad("bad key chain");
          s.scope.chain = { ...(s.past?.chain ?? {}), [s.past?.epoch ?? s.last_epoch]: op.prev }; s.past = null;
        }
        break;
      }
      case "share-close": {
        if (!s.scope) bad("not shared");
        // The owner keeps the last key (under their owner key) and its chain, so what members
        // added stays readable to them and a later sharing can carry the chain on.
        s.last_epoch = s.scope.epoch; s.past = { epoch: s.scope.epoch, owner_wrap: s.scope.owner_wrap, ...(s.scope.owner_env ? { owner_env: s.scope.owner_env } : {}), chain: s.scope.chain ?? {} }; s.scope = null; break;
      }
      case "member-invite": {
        if (!s.scope) bad("share the folder first");
        if (!TIP_ID_RE.test(op.to ?? "") || op.to === s.creator) bad("bad person");
        if (!MEMBER_ROLES.has(op.role)) bad("bad role");
        if (!envelopeOk(op.wrap)) bad("bad key envelope");
        const m = s.scope.members[op.to];
        if (m) bad(m.status === "accepted" ? "already a member" : "already invited");
        if (Object.keys(s.scope.members).length >= MAX_MEMBERS) bad("this folder is shared with as many people as it can be");
        if (!limitOk(op.limit_bytes)) bad("bad storage limit");
        s.scope.members[op.to] = { role: op.role, status: "invited", by: b.by, at: b.at, epoch: s.scope.epoch, wrap: op.wrap, ...(op.limit_bytes != null ? { limit_bytes: op.limit_bytes } : {}) };
        if (s.scope.gone) delete s.scope.gone[op.to];
        break;
      }
      case "member-role": {
        const m = s.scope?.members?.[op.to];
        if (!m) bad("not a member");
        if (!MEMBER_ROLES.has(op.role)) bad("bad role");
        // limit_bytes: how much of the owner's storage this editor may fill in the folder (null: no
        // limit); left out, unchanged.
        if (!limitOk(op.limit_bytes)) bad("bad storage limit");
        if (m.role === op.role && (op.limit_bytes === undefined || (op.limit_bytes ?? null) === (m.limit_bytes ?? null))) bad("that is their role already");
        m.role = op.role; m.role_at = b.at;
        if (op.limit_bytes !== undefined) { if (op.limit_bytes === null) delete m.limit_bytes; else m.limit_bytes = op.limit_bytes; }
        break;
      }
      case "member-remove": {
        if (!s.scope?.members?.[op.to]) bad("not a member");
        delete s.scope.members[op.to]; departed(s.scope, op.to, b.at); break;
      }
      // A new folder key after someone left (SPEC section 19): wrapped for the owner and for every
      // remaining member, with the key before it sealed under it (the key chain), so remaining
      // members still open what was wrapped before and the person who left opens nothing new.
      case "scope-rotate": {
        if (!s.scope) bad("not shared");
        // Only when one is owed (someone left), so two devices never rotate twice for one leave.
        // A folder shared again under an earlier release (an unbound owner wrap above epoch 1) may
        // be given a bound key once, by its owner.
        if (!s.scope.rotation_pending && !(b.by === ownerOf(st) && s.scope.epoch > 1 && s.scope.owner_wrap?.v !== 2)) bad("this folder is not waiting for a new key");
        // The owner's copy: under their owner key (owner_wrap, from the owner), or in an X-Wing
        // envelope to their sharing key (owner_env, from an editor making a key that was owed).
        if (!chainOk(op.chain) || (op.owner_wrap !== undefined) === (op.owner_env !== undefined)) bad("bad key wrap");
        if (op.owner_wrap !== undefined ? !sealedOk(op.owner_wrap) : !envelopeOk(op.owner_env)) bad("bad key wrap");
        // drop: members whose sharing key could not be found; they leave the folder now rather
        // than keep everyone waiting.
        const drop = op.drop ?? [];
        if (!Array.isArray(drop) || drop.length > MAX_MEMBERS || drop.some((t) => !s.scope.members[t])) bad("bad list of people to drop");
        for (const t of drop) { delete s.scope.members[t]; departed(s.scope, t, b.at); }
        const wraps = op.wraps;
        if (wraps == null || typeof wraps !== "object" || Array.isArray(wraps)) bad("bad key envelopes");
        const want = Object.keys(s.scope.members).sort(), got = Object.keys(wraps).sort();
        if (want.length !== got.length || want.some((t, i) => t !== got[i])) bad("a new folder key goes to every remaining member");
        if (got.some((t) => !envelopeOk(wraps[t]))) bad("bad key envelope");
        const e = s.scope.epoch;
        s.scope.chain = { ...(s.scope.chain ?? {}), [e]: op.chain };
        s.scope.epoch = e + 1; s.scope.rotated_at = b.at;
        if (op.owner_wrap !== undefined) { s.scope.owner_wrap = op.owner_wrap; delete s.scope.owner_env; }
        else { s.scope.owner_wrap = null; s.scope.owner_env = op.owner_env; s.scope.rotated_by = b.by; }
        for (const t of got) { s.scope.members[t].wrap = wraps[t]; s.scope.members[t].epoch = e + 1; }
        delete s.scope.rotation_pending; break;
      }
      // The owner turns a key an editor made for them (owner_env) into their own wrap.
      case "owner-wrap": {
        if (!s.scope?.owner_env) bad("nothing to rewrap");
        if (!sealedOk(op.owner_wrap) || op.owner_wrap.v !== 2) bad("bad key wrap");
        s.scope.owner_wrap = op.owner_wrap; delete s.scope.owner_env; break;
      }
      case "member-accept": {
        const m = s.scope.members[b.by];
        if (m.status !== "invited") bad("already accepted");
        // Acceptance covers what the folder holds now and what is added later (the invitation says so).
        if (op.future !== true) bad("accepting a shared folder covers what is added later");
        m.status = "accepted"; m.accepted_at = b.at; break;
      }
      case "member-leave": { delete s.scope.members[b.by]; departed(s.scope, b.by, b.at); break; }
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

// Someone left a shared folder or was removed: they held its key, so it needs a new one before
// anything else is sealed for the folder, and their file shares are taken back.
function departed(scope, tip, at) {
  scope.rotation_pending = true;
  const gone = { ...(scope.gone ?? {}) }; delete gone[tip]; gone[tip] = at;
  const keys = Object.keys(gone); for (const k of keys.slice(0, Math.max(0, keys.length - MAX_GONE))) delete gone[k];
  scope.gone = gone;
}

// The state of an item at a moment, from its ordered history: used for point-in-time restore.
// The history holds the item's own changes; versions at that moment are those added by then.
// signerOk(tip, at): whether someone other than the creator, the owner and the folder's members
// could sign a change then (an editor of the shared folder it sat in).
export async function resourceAt(kind, id, creator, log, at, { signerOk = null, space = null } = {}) {
  let s = await initialResource(kind, id, creator);
  for (const e of log) { if (e.change.body.at > at) break; s = await applyResource(s, e.change, { rights: "replay", signerOk, space: e.change.body.seq === 1 ? space : null }); }
  return s;
}

// What a list shows: never the history, only the current state.
// viewer: who asks. The owner sees every member and wrap; a member sees the member list with
// roles, only their own envelope, the key chain (each older key sealed under the next, so only a
// holder of a newer key opens it) and whether a new key is owed, never the owner's own wraps.
export const scopeView = (scope, viewer, creator) => !scope ? null : viewer === creator ? { ...scope, rotation_pending: !!scope.rotation_pending, chain: scope.chain ?? {} } : { epoch: scope.epoch, opened_at: scope.opened_at, rotation_pending: !!scope.rotation_pending, chain: scope.chain ?? {}, members: Object.fromEntries(Object.entries(scope.members).map(([t, m]) => [t, t === viewer ? m : { role: m.role, status: m.status, at: m.at, ...(m.limit_bytes != null ? { limit_bytes: m.limit_bytes } : {}) }])) };
export const resourceSummary = (s, viewer = s.creator) => ({ kind: s.kind, id: s.id, creator: s.creator, space: ownerOf(s), past: viewer === ownerOf(s) ? s.past ?? null : null, seq: s.seq, last_epoch: s.last_epoch ?? null, head: s.head, parent: s.parent, name: s.name, key: viewer === s.creator ? s.key : null, created_at: s.created_at, trash: s.trash, current: s.current, versions: s.versions.length, scope: scopeView(s.scope ?? null, viewer, ownerOf(s)), skey: s.skey ?? null, ...(s.kind === "file" ? { current_at: s.versions.find((v) => v.object_id === s.current)?.at ?? null, version_list: s.versions.map((v) => ({ object_id: v.object_id, at: v.at })) } : {}) });
