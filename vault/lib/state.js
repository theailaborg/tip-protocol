// File history (spec section 14). Every change to who can open or manage a file is one
// owner-signed change. The audit service puts changes in order and countersigns each one, and
// places accept only the next change in that order, so a file has exactly one history: a
// removed owner cannot slip in a backdated change and two owners cannot split it.
//
// This module is pure: it checks what a change does against the state before it. Signatures
// are checked by the caller (places, the audit service, clients) before apply() is called.
import { canon, b64, sha256 } from "./util.js";
import { coreCanon, checkHeaderShape } from "./format.js";
import { headerHash } from "./signed.js";

export const TIP_ID_RE = /^tip:\/\/id\/[A-Z]{2}-[0-9a-f]{16}$/;
export const CTID_RE = /^tip:\/\/c\/[A-Za-z0-9][A-Za-z0-9-]{4,90}$/;
export const MAX_LOG = 1024;      // changes kept per file
// Past MAX_LOG, a file keeps taking changes that only remove someone or let the creator delete,
// up to this many more, so a full history can never freeze a file or keep a bad owner in.
export const LOG_RESERVE = 256;
// The history of one file may hold this much (its JSON, headers included), plus the same kind of
// reserve for changes that only remove people.
export const MAX_LOG_BYTES = 8 << 20;
export const LOG_RESERVE_BYTES = 2 << 20;
// The last part of the reserve is kept for the creator alone, so other owners cannot use all of
// it up and leave the creator unable to remove them (review B, CR-B-2).
export const CREATOR_RESERVE = 64;
export const CREATOR_RESERVE_BYTES = 512 << 10;
// A change that only removes people, links, or lets the creator delete. A header operation
// counts only beside an operation that removes someone; a header change on its own is never a
// removal (review B, CR-B-2).
const REMOVALS = ["remove-owner", "unshare", "team-unlock", "ctid-unlink"];
export const isRemovalOnly = (st, b) => Array.isArray(b?.ops) && b.ops.length > 0
  && b.ops.every((o) => [...REMOVALS, "header", "restore", "restore-request"].includes(o?.op) || (["delete-request", "trash"].includes(o?.op) && (b.as ?? b.by) === st.creator) || (o?.op === "trash" && !!st.payer && b.as == null && b.by === st.payer))
  && b.ops.some((o) => o?.op !== "header");
// History size, counted one way everywhere (places and the audit service): the length of the
// JSON of every stored entry (change, certificate, order and header) (review B, CR-B-6).
export const entryBytes = (e) => JSON.stringify(e).length;
export const logBytes = (log) => (log ?? []).reduce((a, e) => a + entryBytes(e), 0);
// Whether a history of `bytes` may take this change: removals use the reserve, and the last part
// of the reserve is the creator's.
export function historyRoom(st, b, bytes) {
  const removal = isRemovalOnly(st, b), creator = (b?.as ?? b?.by) === st.creator;
  const cap = MAX_LOG_BYTES + (removal ? LOG_RESERVE_BYTES - (creator ? 0 : CREATOR_RESERVE_BYTES) : 0);
  return bytes <= cap;
}
// Trash (SPEC section 13a). A file moved to Trash stays 30 days, then every place deletes it on
// its own, on the date the owner's signed change carries. Nobody can shorten or stretch that
// date. A restore must reach the audit service at least an hour before it, so a place whose
// clock runs a little ahead never deletes a file the audit service has just restored.
export const TRASH_MS = 30 * 86400e3;
export const RESTORE_CUTOFF_MS = 3600e3;
// Places keep the bytes this long after the Trash date before they erase them, so a restore made
// before the cutoff that reached a place late still brings the file back there. Nobody is served
// the file in that time (servesTo below).
export const TRASH_GRACE_MS = 86400e3;
// Deleting for good needs a fresh fingerprint or face check: the change must be signed under a
// short certificate with the "erase" scope, which the TIP-ID side issues only after that check
// (lib/keys.js eraseCertBody). Enforced for changes dated from this time; null means not yet
// (so places, the audit service and VP can be upgraded first, then the date is set).
export const ERASE_CHECK_FROM = null;
export const inTrash = (st) => !!st?.trash;
export const trashDue = (st, t) => !!st?.trash && t >= st.trash.until;
export const MAX_PEOPLE = 256;    // owners plus people a file is shared with
export const MAX_OPS = 8;         // operations in one change
const KINDS = new Set(["person", "org"]);

export class StateError extends Error { constructor(msg) { super(msg); this.status = 400; } }
const bad = (msg) => { throw new StateError(msg); };

// The value that seq 1 points back to, so a change can never be moved to another file.
export async function startHash(objectId) { return b64(await sha256("tip-vault change start v1|" + objectId)); }
// Hash of one signed change, body and signature together.
export async function changeHash(change) { return b64(await sha256("tip-vault change v1|" + canon(change))); }

// State when a file is first stored: the creator is the only owner, and every lock in the
// first header belongs to the creator.
export async function initialState({ objectId, creator, header, at = 0 }) {
  if (!TIP_ID_RE.test(creator ?? "")) bad("bad creator");
  const kids = {}; for (const s of header.stanzas) kids[s.kid] = creator;
  return { object_id: objectId, creator, seq: 0, head: await startHash(objectId), header_hash: await headerHash(header), owners: { [creator]: { added_by: null, kid: null, kind: "person", at } }, readers: {}, editors: {}, introduced: {}, kids, deletion: null, deleted: false, ctids: [] };
}

export const isOwner = (st, tip) => !!tip && Object.hasOwn(st.owners, tip);
export const isReader = (st, tip) => !!tip && Object.hasOwn(st.readers, tip);
// An editor of an organization that owns the file, holding a team lock of their own. Whether
// they are still an editor right now is checked against the live roster by whoever asks.
export const teamLock = (st, tip) => { const e = tip && st.editors && Object.hasOwn(st.editors, tip) ? st.editors[tip] : null; return e && isOwner(st, e.org) ? e : null; };
// A person a file was shared with may take themselves off it: one "unshare" naming themselves,
// with the header change that drops their own lock, and nothing else (nobody
// keeps a file in their vault that they did not want). Every place and the audit service apply
// this same rule, so it holds wherever the history is replayed.
// It carries no header operation: the leaver's own lock stays in the header, marked departed.
// Nobody but an owner can rewrite a header, because the places cannot check its seal (review
// 2026-12-17: a reader's rewritten header could lock every owner out). The leaver held the file
// key already, and places stop serving the file to them once they cannot open it. The change is
// exactly these fields and small, so it cannot be used to fill a file's history.
const LEAVE_KEYS = "at,by,object_id,ops,prev,seq,t,v";
export const isSelfLeave = (st, b) => !!b && b.as == null && isReader(st, b.by) && !isOwner(st, b.by)
  && Object.keys(b).sort().join(",") === LEAVE_KEYS
  && Array.isArray(b.ops) && b.ops.length === 1 && b.ops[0] && Object.keys(b.ops[0]).sort().join(",") === "op,to"
  && b.ops[0].op === "unshare" && b.ops[0].to === b.by
  && JSON.stringify(b).length <= 2048;
// The account a file is billed to when it is not its creator (a file an editor added to someone's
// shared folder, SPEC section 19), named once by the creator in the file's history. That payer
// may move the file to Trash and restore it, alone, without being an owner and without the
// creator's approval; the usual Trash rules then apply (30 days, then deleted for good).
const payerTrashed = (s) => !!s.trash && !!s.payer && s.trash.by === s.payer;
export const isPayerAct = (st, b) => !!b && b.as == null && !!st.payer && b.by === st.payer
  && Array.isArray(b.ops) && b.ops.length === 1 && ["trash", "restore"].includes(b.ops[0]?.op);
export const canOpen = (st, tip) => !st.deleted && (isOwner(st, tip) || isReader(st, tip) || !!teamLock(st, tip));
// Who a place serves the file to right now. While it is in Trash only its owners (and editors of
// an owning organization) can open it; people it was shared with keep their access, unused,
// until it is restored. canOpen still decides whose own locks are kept.
export const servesTo = (st, tip, now = null) => canOpen(st, tip) && (!st.trash || ((isOwner(st, tip) || !!teamLock(st, tip)) && !(now != null && now >= st.trash.until)));
// A change that deletes a file for good: the creator's own deletion, or a second owner's approval
// of a request that did not ask for Trash.
export const erases = (st, b) => Array.isArray(b?.ops) && b.ops.some((o) => (o?.op === "delete-request" && !o.trash && (b.as ?? b.by) === st.creator)
  || (o?.op === "delete-approve" && st.deletion && !st.deletion.trash));
export const people = (st) => [...Object.keys(st.owners), ...Object.keys(st.readers), ...Object.keys(st.editors ?? {})];

// Everyone who ever brought a person in as an owner, then everyone who brought those in, and so
// on. Kept forever (st.introduced): removing someone in the middle never cuts the chain
// (security review round 3, finding 1).
function lineage(st, tip) {
  const intro = st.introduced ?? {}, seen = new Set(), todo = [...(intro[tip] ?? []), st.owners[tip]?.added_by].filter(Boolean);
  while (todo.length) { const t = todo.pop(); if (seen.has(t)) continue; seen.add(t); for (const x of intro[t] ?? []) todo.push(x); const a = st.owners[t]?.added_by; if (a) todo.push(a); }
  return seen;
}
// Two owners approve a deletion together only if neither brought the other in, directly or
// through someone they added, and they share no one who brought them in other than the creator.
// So one taken-over account cannot add a helper, or two helpers side by side, and delete
// (review B, CR-B-1).
export const independent = (st, a, b) => {
  if (a === b) return false;
  const la = lineage(st, a), lb = lineage(st, b);
  if (la.has(b) || lb.has(a)) return false;
  for (const t of la) if (t !== st.creator && lb.has(t)) return false;
  return true;
};

// Apply one change. `prevHeader` is the header before it; `newHeader` is required when the
// change has a header operation. Returns the new state and the header to keep. A client that
// only checks who may open a file (it does not hold every header) passes { headers: false };
// places and the audit service always check headers.
// An editor of an organization's team acts for that organization when it is an owner: the change
// is signed by the editor (`by`) and names the organization (`as`). isEditor(org, tip, at) reads
// the organization's roster at the change's own time; the organization is the owner that acts.
export async function apply(st, { change, header: newHeader }, prevHeader, { headers = true, isEditor = null, erase = null, eraseFrom = ERASE_CHECK_FROM } = {}) {
  const b = change?.body;
  if (!b || b.t !== "tip-vault-change" || b.v !== 1) bad("not a change");
  if (st.deleted) bad("this file was deleted");
  // Past its Trash date the file is deleted, whatever a place has done about it yet.
  if (st.trash && Number.isSafeInteger(b.at) && b.at >= st.trash.until) bad("this file left the Trash and was deleted");
  if (b.object_id !== st.object_id) bad("change is for another file");
  if (b.seq !== st.seq + 1 || b.prev !== st.head) bad("change is out of order");
  if (!Array.isArray(b.ops) || !b.ops.length || b.ops.length > MAX_OPS) bad("bad operation list");
  // A full history still takes changes that only remove people (or the creator's deletion).
  const removalOnly = isRemovalOnly(st, b);
  const reserveEnd = MAX_LOG + LOG_RESERVE - ((b.as ?? b.by) === st.creator ? 0 : CREATOR_RESERVE);
  if (st.seq + 1 > MAX_LOG && !(removalOnly && st.seq + 1 <= reserveEnd)) bad("this file has too many changes");
  if (!Number.isSafeInteger(b.at)) bad("bad time");
  const editorOf = async (org, tip) => { if (!isEditor) bad("the organization's team cannot be checked here"); return !!(await isEditor(org, tip, b.at)); };
  let actor = b.by;
  if (b.as != null) {
    if (!TIP_ID_RE.test(b.as ?? "") || st.owners[b.as]?.kind !== "org" || !isOwner(st, b.as) || b.as === b.by) bad("only an owner, or an editor of an organization that owns it, can change this file");
    if (!(await editorOf(b.as, b.by))) bad("only an owner, or an editor of an organization that owns it, can change this file");
    actor = b.as;
  } else if (!isOwner(st, b.by) && !isSelfLeave(st, b) && !isPayerAct(st, b)) bad("only an owner, or an editor of an organization that owns it, can change this file");
  const via = b.as != null ? { via: b.by } : {};
  // Deleting for good needs the fresh check. erase is true, false, or null (the caller cannot
  // tell, as a client replaying a history without certificates: then nothing is enforced here).
  if (eraseFrom != null && erase === false && b.at >= eraseFrom && erases(st, b)) bad("deleting for good needs a fresh fingerprint or face check");
  // Nothing new is added to a file in Trash: restore it first.
  if (st.trash && b.ops.some((o) => ["share", "add-owner", "team-lock", "ctid"].includes(o?.op))) bad("restore the file from Trash first");
  const s = structuredClone(st); s.editors = s.editors ?? {}; s.introduced = s.introduced ?? {};
  // An approval cannot ride with changes to who the owners are (review round 3, finding 1).
  if (b.ops.some((o) => o?.op === "delete-approve") && b.ops.some((o) => ["add-owner", "remove-owner"].includes(o?.op))) bad("approve a deletion on its own, not together with owner changes");
  const named = new Map(); // kid -> TIP-ID, locks this change adds
  let headerOp = null;
  for (const op of b.ops) {
    switch (op?.op) {
      case "share": {
        s.shared_ever = true;
        if (!TIP_ID_RE.test(op.to ?? "") || isOwner(s, op.to) || isReader(s, op.to) || Object.hasOwn(s.editors, op.to)) bad("cannot share with that TIP-ID");
        if (typeof op.kid !== "string" || !op.kid.startsWith("xw:") || op.kid.length > 64) bad("bad lock id");
        s.readers[op.to] = { by: actor, ...via, kid: op.kid, at: b.at }; named.set(op.kid, op.to);
        // Shared again with someone who left: their departed lock, still in the header, is theirs
        // again, so no header change is needed (the lock id comes from their key).
        if (s.departed?.[op.kid] && s.kids[op.kid] === op.to) delete s.departed[op.kid];
        break;
      }
      case "unshare": {
        if (!isReader(s, op.to)) bad("that TIP-ID has no access");
        delete s.readers[op.to];
        // Leaving: their lock stays until an owner next rewrites the header.
        if (op.to === b.by && !isOwner(st, b.by)) { s.departed = s.departed ?? {}; for (const [k, t] of Object.entries(s.kids)) if (t === op.to) s.departed[k] = true; }
        break;
      }
      case "add-owner": {
        s.shared_ever = true;
        if (!TIP_ID_RE.test(op.to ?? "") || isOwner(s, op.to) || !KINDS.has(op.kind)) bad("cannot add that owner");
        if (typeof op.kid !== "string" || !op.kid.startsWith("xw:") || op.kid.length > 64) bad("bad lock id");
        delete s.readers[op.to]; delete s.editors[op.to];
        s.owners[op.to] = { added_by: actor, ...via, kid: op.kid, kind: op.kind, at: b.at }; named.set(op.kid, op.to);
        if (!(s.introduced[op.to] ?? []).includes(actor)) s.introduced[op.to] = [...(s.introduced[op.to] ?? []), actor].slice(-64);
        break;
      }
      case "remove-owner": {
        if (!isOwner(s, op.to)) bad("that TIP-ID is not an owner");
        if (Object.keys(s.owners).length <= 1) bad("the last owner cannot be removed");
        if (op.to === s.creator && actor !== s.creator) bad("only the creator can remove the creator");
        delete s.owners[op.to];
        // An organization that stops owning the file takes its editors' team locks with it.
        for (const [t, e] of Object.entries(s.editors)) if (e.org === op.to) delete s.editors[t];
        if (s.deletion?.requested_by === op.to) s.deletion = null;
        if (s.restore?.requested_by === op.to) s.restore = null;
        break;
      }
      case "header": {
        if (headerOp) bad("one header per change");
        headerOp = op; break;
      }
      case "delete-request": {
        if (s.deletion) bad("a deletion is already waiting");
        if (op.trash !== undefined && op.trash !== true) bad("bad deletion");
        if (s.trash) {
          // In Trash, only the creator deletes it for good.
          if (actor !== s.creator || op.trash) bad("only the creator deletes a file in Trash for good");
          s.deletion = { requested_by: actor, ...via, approved_by: null, seq: b.seq, at: b.at }; s.deleted = true; break;
        }
        // The creator moves a file to Trash with the trash operation; trash: true here is a
        // request by another owner, which a second owner approves into Trash.
        if (op.trash && actor === s.creator) bad("the creator moves a file to Trash directly");
        s.deletion = { requested_by: actor, ...via, approved_by: null, seq: b.seq, at: b.at, ...(op.trash ? { trash: true } : {}) };
        if (actor === s.creator) s.deleted = true;
        break;
      }
      case "trash": {
        if (actor !== s.creator && !(s.payer && actor === s.payer)) bad("only the creator moves a file to Trash; another owner asks, and a second owner approves");
        if (s.trash) bad("this file is already in Trash");
        if (s.deletion) bad("a deletion is already waiting");
        s.trash = { by: actor, ...via, at: b.at, seq: b.seq, until: b.at + TRASH_MS }; break;
      }
      case "restore-request": {
        if (!s.trash) bad("this file is not in Trash");
        if (payerTrashed(s) && actor !== s.payer) bad("the file's payer moved it to Trash; only the payer restores it");
        if (actor === s.creator) bad("the creator restores directly");
        if (s.restore) bad("a restore is already waiting");
        if (b.at > s.trash.until - RESTORE_CUTOFF_MS) bad("it is too late to restore this file");
        s.restore = { requested_by: actor, ...via, seq: b.seq, at: b.at }; break;
      }
      case "restore": {
        if (!s.trash) bad("this file is not in Trash");
        if (b.at > s.trash.until - RESTORE_CUTOFF_MS) bad("it is too late to restore this file");
        // Moved to Trash by its payer: only the payer restores it (the creator may keep it at
        // their own cost instead, "keep"). Otherwise the creator, the file's payer, or a second
        // owner approving another owner's waiting request.
        if (payerTrashed(s) && actor !== s.payer) bad("the file's payer moved it to Trash; only the payer restores it");
        if (actor !== s.creator && !(s.payer && actor === s.payer)) {
          const r = s.restore;
          if (!r || op.request_seq !== r.seq) bad("a second owner must approve a waiting restore");
          if (actor === r.requested_by) bad("a second owner must approve");
          if (!independent(s, actor, r.requested_by)) bad("an owner who brought the other in, or was brought in by them, cannot approve");
          if (!(s.owners[actor]?.at < r.at)) bad("an owner added after the request cannot approve it");
          if (!isOwner(s, r.requested_by)) bad("the owner who asked is no longer an owner");
        }
        s.trash = null; s.restore = null; break;
      }
      case "restore-cancel": {
        if (!s.restore) bad("no restore is waiting");
        // The owner who asked, or the creator; nobody else can keep blocking a restore.
        if (actor !== s.restore.requested_by && actor !== s.creator) bad("only the owner who asked, or the creator, can cancel a restore");
        s.restore = null; break;
      }
      case "delete-approve": {
        const d = s.deletion; if (!d || s.deleted) bad("no deletion is waiting");
        if (op.request_seq !== d.seq) bad("that is not the waiting deletion");
        if (actor === d.requested_by) bad("a second owner must approve");
        if (actor !== s.creator && !independent(s, actor, d.requested_by)) bad("an owner who brought the other in, or was brought in by them, cannot approve");
        // Only someone who was already an owner when the deletion was asked for can approve it.
        if (actor !== s.creator && !(s.owners[actor]?.at < d.at)) bad("an owner added after the request cannot approve it");
        if (!isOwner(s, d.requested_by)) bad("the owner who asked is no longer an owner");
        if (d.trash) {
          // Approved into Trash: the request ends, and the file waits 30 days from now.
          s.trash = { by: d.requested_by, ...(d.via ? { via: d.via } : {}), approved_by: actor, ...(b.as != null ? { approved_via: b.by } : {}), at: b.at, seq: b.seq, until: b.at + TRASH_MS };
          s.deletion = null; break;
        }
        s.deleted = true; d.approved_by = actor; if (b.as != null) d.approved_via = b.by; d.approved_seq = b.seq; break;
      }
      case "delete-cancel": {
        if (!s.deletion || s.deleted) bad("no deletion is waiting");
        s.deletion = null; break;
      }
      // The creator takes back a file its payer moved to Trash and pays for it from now on: out
      // of Trash, no payer any more (SPEC section 19). The audit service moves the bill.
      case "keep": {
        if (actor !== s.creator || b.as != null) bad("only the creator keeps a file at their own cost");
        if (!payerTrashed(s)) bad("only a file its payer moved to Trash is kept this way");
        if (b.at > s.trash.until - RESTORE_CUTOFF_MS) bad("it is too late to restore this file");
        s.trash = null; s.restore = null; s.kept = { by: actor, at: b.at, seq: b.seq, payer: s.payer }; delete s.payer; break;
      }
      case "payer": {
        // The creator names who pays for the file, once (SPEC section 19).
        if (actor !== s.creator || b.as != null) bad("only the creator names who pays for a file");
        if (s.payer || s.kept) bad("this file already names who pays for it");
        if (!TIP_ID_RE.test(op.to ?? "") || op.to === s.creator) bad("bad payer");
        s.payer = op.to; break;
      }
      case "ctid": {
        if (!CTID_RE.test(op.ctid ?? "") || !/^[0-9a-f]{64}$/.test(op.media_id ?? "")) bad("bad CTID");
        if (s.ctids.some((c) => c.ctid === op.ctid)) bad("that CTID is already linked");
        if (s.ctids.length >= 8) bad("too many CTIDs");
        s.ctids.push({ ctid: op.ctid, media_id: op.media_id, by: actor, ...via, at: b.at }); break;
      }
      case "ctid-unlink": {
        if (!s.ctids.some((c) => c.ctid === op.ctid)) bad("that CTID is not linked");
        s.ctids = s.ctids.filter((c) => c.ctid !== op.ctid); break;
      }
      case "team-lock": {
        s.shared_ever = true;
        // A lock of their own for a current editor of an organization that owns the file.
        if (s.owners[op.org]?.kind !== "org" || !TIP_ID_RE.test(op.to ?? "") || isOwner(s, op.to) || isReader(s, op.to) || Object.hasOwn(s.editors, op.to)) bad("cannot give that TIP-ID a team lock");
        if (typeof op.kid !== "string" || !op.kid.startsWith("xw:") || op.kid.length > 64) bad("bad lock id");
        if (!(await editorOf(op.org, op.to))) bad("that TIP-ID is not an editor of the organization's team");
        s.editors[op.to] = { org: op.org, kid: op.kid, by: actor, ...via, at: b.at }; named.set(op.kid, op.to); break;
      }
      case "team-unlock": {
        if (!Object.hasOwn(s.editors, op.to ?? "")) bad("that TIP-ID has no team lock");
        delete s.editors[op.to]; break;
      }
      default: bad("unknown operation");
    }
  }
  if (people(s).length > MAX_PEOPLE) bad("too many people on this file");
  // Without the headers, still track which header the history says is current, so a client
  // can check the header a place serves is that one (security review round 3, finding 4).
  if (!headers) { if (headerOp) s.header_hash = headerOp.header_hash; s.seq = b.seq; s.head = await changeHash(change); return { state: s, header: prevHeader }; }
  let header = prevHeader;
  if (headerOp) {
    if (!newHeader) bad("missing header");
    try { checkHeaderShape(newHeader); } catch (e) { bad("bad header: " + e.message); }
    if (coreCanon(newHeader) !== coreCanon(prevHeader)) bad("the fixed part of the header cannot change");
    if (headerOp.header_hash !== await headerHash(newHeader)) bad("header hash mismatch");
    const before = new Set(prevHeader.stanzas.map((x) => x.kid)), after = new Set(newHeader.stanzas.map((x) => x.kid));
    // A lock that stays must stay exactly as it was: nobody can swap someone's lock for one they
    // cannot open under the same id (security review round 3, finding 2).
    const prevBy = new Map(prevHeader.stanzas.map((x) => [x.kid, canon(x)]));
    for (const x of newHeader.stanzas) if (prevBy.has(x.kid) && prevBy.get(x.kid) !== canon(x)) bad("a lock cannot be changed, only added or removed");
    if (st.seq + 1 > MAX_LOG && [...after].some((k) => !before.has(k))) bad("a full history only takes changes that remove people");
    // A header change must add or remove a lock; one that changes nothing only fills the history.
    if (before.size === after.size && [...after].every((k) => before.has(k))) bad("a header change must add or remove a lock");
    for (const kid of after) if (!before.has(kid)) { if (!named.has(kid)) bad("a lock was added for nobody this change names"); s.kids[kid] = named.get(kid); }
    for (const kid of before) if (!after.has(kid)) { delete s.kids[kid]; if (s.departed) delete s.departed[kid]; }
    header = newHeader; s.header_hash = headerOp.header_hash;
  } else if (newHeader) bad("a header was sent without a header operation");
  // A lock this change names belongs to someone who can open the file again (shared again, made an
  // owner, given a team lock), so it is no longer marked departed (review 2026-12-17, finding 6).
  if (s.departed) { for (const [kid, to] of named) if (s.departed[kid] && s.kids[kid] === to) delete s.departed[kid]; if (!Object.keys(s.departed).length) delete s.departed; }
  // The header holds only locks of people who can open the file, and every lock this change
  // names must be in it. Nobody can strip a current owner's or reader's lock.
  const active = (tip) => isOwner(s, tip) || isReader(s, tip) || !!teamLock(s, tip);
  for (const kid of header.stanzas.map((x) => x.kid)) if (!active(s.kids[kid]) && !s.departed?.[kid]) bad("the header still holds a lock for someone who was removed");
  for (const [kid] of named) if (!header.stanzas.some((x) => x.kid === kid)) bad("the new person's lock is missing from the header");
  const wasActive = (tip) => isOwner(st, tip) || isReader(st, tip) || !!teamLock(st, tip);
  for (const x of prevHeader.stanzas) if (wasActive(st.kids[x.kid]) && active(st.kids[x.kid]) && !header.stanzas.some((y) => y.kid === x.kid)) bad("a current owner's or reader's lock cannot be removed");
  s.seq = b.seq; s.head = await changeHash(change);
  return { state: s, header };
}

// Replay a whole history from the first header, as a place does when it receives a copy.
// verifyEntry(entry, stateBefore) must check the owner's and the audit service's signatures.
export async function replay({ objectId, creator, firstHeader, log, verifyEntry, notBefore = null, isEditor = null, eraseFrom = ERASE_CHECK_FROM }) {
  let st = await initialState({ objectId, creator, header: firstHeader }), header = firstHeader;
  if (!Array.isArray(log) || log.length > MAX_LOG + LOG_RESERVE) bad("bad history");
  for (const e of log) { const v = await verifyEntry(e, st, { notBefore }); ({ state: st, header } = await apply(st, e, header, { isEditor, erase: eraseScope(v), eraseFrom })); }
  return { state: st, header };
}

// Whether a verified certificate (from verifyEntry) carries the fresh-check scope, or null when
// the verifier did not say.
export const eraseScope = (v) => (v && Array.isArray(v.scope) ? v.scope.includes("erase") : null);

// What the page shows: owners with who added them, readers, a waiting deletion, linked CTIDs.
export function summary(st) {
  return { kids: st.kids, departed: Object.keys(st.departed ?? {}), creator: st.creator, seq: st.seq, head: st.head, owners: Object.entries(st.owners).map(([tip, o]) => ({ tip_id: tip, kind: o.kind, added_by: o.added_by, ...(o.via ? { via: o.via } : {}), at: o.at })), readers: Object.entries(st.readers).map(([tip, r]) => ({ tip_id: tip, by: r.by, at: r.at })), editors: Object.entries(st.editors ?? {}).map(([tip, e]) => ({ tip_id: tip, org: e.org, by: e.by, at: e.at })), deletion: st.deletion, deleted: st.deleted, trash: st.trash ?? null, restore: st.restore ?? null, ctids: st.ctids, payer: st.payer ?? null, kept: st.kept ?? null, shared_ever: !!st.shared_ever };
}
