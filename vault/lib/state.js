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
  return { object_id: objectId, creator, seq: 0, head: await startHash(objectId), header_hash: await headerHash(header), owners: { [creator]: { added_by: null, kid: null, kind: "person", at } }, readers: {}, kids, deletion: null, deleted: false, ctids: [] };
}

export const isOwner = (st, tip) => !!tip && Object.hasOwn(st.owners, tip);
export const isReader = (st, tip) => !!tip && Object.hasOwn(st.readers, tip);
export const canOpen = (st, tip) => !st.deleted && (isOwner(st, tip) || isReader(st, tip));
export const people = (st) => [...Object.keys(st.owners), ...Object.keys(st.readers)];

// Who brought a person in, then who brought that person in, back to the creator.
function lineage(st, tip) {
  const seen = new Set(); let cur = st.owners[tip]?.added_by ?? null;
  while (cur && !seen.has(cur)) { seen.add(cur); cur = st.owners[cur]?.added_by ?? null; }
  return seen;
}
// Two owners approve a deletion together only if neither brought the other in, directly or
// through someone they added. So one taken-over account cannot add a helper and delete.
export const independent = (st, a, b) => a !== b && !lineage(st, a).has(b) && !lineage(st, b).has(a);

// Apply one change. `prevHeader` is the header before it; `newHeader` is required when the
// change has a header operation. Returns the new state and the header to keep. A client that
// only checks who may open a file (it does not hold every header) passes { headers: false };
// places and the audit service always check headers.
export async function apply(st, { change, header: newHeader }, prevHeader, { headers = true } = {}) {
  const b = change?.body;
  if (!b || b.t !== "tip-vault-change" || b.v !== 1) bad("not a change");
  if (st.deleted) bad("this file was deleted");
  if (b.object_id !== st.object_id) bad("change is for another file");
  if (b.seq !== st.seq + 1 || b.prev !== st.head) bad("change is out of order");
  if (st.seq + 1 > MAX_LOG) bad("this file has too many changes");
  if (!isOwner(st, b.by)) bad("only an owner can change this file");
  if (!Array.isArray(b.ops) || !b.ops.length || b.ops.length > MAX_OPS) bad("bad operation list");
  if (!Number.isSafeInteger(b.at)) bad("bad time");
  const s = structuredClone(st);
  const named = new Map(); // kid -> TIP-ID, locks this change adds
  let headerOp = null;
  for (const op of b.ops) {
    switch (op?.op) {
      case "share": {
        if (!TIP_ID_RE.test(op.to ?? "") || isOwner(s, op.to) || isReader(s, op.to)) bad("cannot share with that TIP-ID");
        if (typeof op.kid !== "string" || !op.kid.startsWith("xw:") || op.kid.length > 64) bad("bad lock id");
        s.readers[op.to] = { by: b.by, kid: op.kid, at: b.at }; named.set(op.kid, op.to); break;
      }
      case "unshare": {
        if (!isReader(s, op.to)) bad("that TIP-ID has no access");
        delete s.readers[op.to]; break;
      }
      case "add-owner": {
        if (!TIP_ID_RE.test(op.to ?? "") || isOwner(s, op.to) || !KINDS.has(op.kind)) bad("cannot add that owner");
        if (typeof op.kid !== "string" || !op.kid.startsWith("xw:") || op.kid.length > 64) bad("bad lock id");
        delete s.readers[op.to];
        s.owners[op.to] = { added_by: b.by, kid: op.kid, kind: op.kind, at: b.at }; named.set(op.kid, op.to); break;
      }
      case "remove-owner": {
        if (!isOwner(s, op.to)) bad("that TIP-ID is not an owner");
        if (Object.keys(s.owners).length <= 1) bad("the last owner cannot be removed");
        if (op.to === s.creator && b.by !== s.creator) bad("only the creator can remove the creator");
        delete s.owners[op.to];
        if (s.deletion?.requested_by === op.to) s.deletion = null;
        break;
      }
      case "header": {
        if (headerOp) bad("one header per change");
        headerOp = op; break;
      }
      case "delete-request": {
        if (s.deletion) bad("a deletion is already waiting");
        if (b.by === s.creator) { s.deleted = true; s.deletion = { requested_by: b.by, approved_by: null, seq: b.seq, at: b.at }; }
        else s.deletion = { requested_by: b.by, approved_by: null, seq: b.seq, at: b.at };
        break;
      }
      case "delete-approve": {
        const d = s.deletion; if (!d || s.deleted) bad("no deletion is waiting");
        if (op.request_seq !== d.seq) bad("that is not the waiting deletion");
        if (b.by === d.requested_by) bad("a second owner must approve");
        if (b.by !== s.creator && !independent(s, b.by, d.requested_by)) bad("an owner who brought the other in, or was brought in by them, cannot approve");
        if (!isOwner(s, d.requested_by)) bad("the owner who asked is no longer an owner");
        s.deleted = true; d.approved_by = b.by; d.approved_seq = b.seq; break;
      }
      case "delete-cancel": {
        if (!s.deletion || s.deleted) bad("no deletion is waiting");
        s.deletion = null; break;
      }
      case "ctid": {
        if (!CTID_RE.test(op.ctid ?? "") || !/^[0-9a-f]{64}$/.test(op.media_id ?? "")) bad("bad CTID");
        if (s.ctids.some((c) => c.ctid === op.ctid)) bad("that CTID is already linked");
        if (s.ctids.length >= 8) bad("too many CTIDs");
        s.ctids.push({ ctid: op.ctid, media_id: op.media_id, by: b.by, at: b.at }); break;
      }
      default: bad("unknown operation");
    }
  }
  if (Object.keys(s.owners).length + Object.keys(s.readers).length > MAX_PEOPLE) bad("too many people on this file");
  if (!headers) { s.seq = b.seq; s.head = await changeHash(change); return { state: s, header: prevHeader }; }
  let header = prevHeader;
  if (headerOp) {
    if (!newHeader) bad("missing header");
    try { checkHeaderShape(newHeader); } catch (e) { bad("bad header: " + e.message); }
    if (coreCanon(newHeader) !== coreCanon(prevHeader)) bad("the fixed part of the header cannot change");
    if (headerOp.header_hash !== await headerHash(newHeader)) bad("header hash mismatch");
    const before = new Set(prevHeader.stanzas.map((x) => x.kid)), after = new Set(newHeader.stanzas.map((x) => x.kid));
    for (const kid of after) if (!before.has(kid)) { if (!named.has(kid)) bad("a lock was added for nobody this change names"); s.kids[kid] = named.get(kid); }
    for (const kid of before) if (!after.has(kid)) delete s.kids[kid];
    header = newHeader; s.header_hash = headerOp.header_hash;
  } else if (newHeader) bad("a header was sent without a header operation");
  // The header holds only locks of people who can open the file, and every lock this change
  // names must be in it. Nobody can strip a current owner's or reader's lock.
  const active = (tip) => isOwner(s, tip) || isReader(s, tip);
  for (const kid of header.stanzas.map((x) => x.kid)) if (!active(s.kids[kid])) bad("the header still holds a lock for someone who was removed");
  for (const [kid] of named) if (!header.stanzas.some((x) => x.kid === kid)) bad("the new person's lock is missing from the header");
  for (const x of prevHeader.stanzas) if (active(st.kids[x.kid]) && !header.stanzas.some((y) => y.kid === x.kid)) bad("a current owner's or reader's lock cannot be removed");
  s.seq = b.seq; s.head = await changeHash(change);
  return { state: s, header };
}

// Replay a whole history from the first header, as a place does when it receives a copy.
// verifyEntry(entry, stateBefore) must check the owner's and the audit service's signatures.
export async function replay({ objectId, creator, firstHeader, log, verifyEntry, notBefore = null }) {
  let st = await initialState({ objectId, creator, header: firstHeader }), header = firstHeader;
  if (!Array.isArray(log) || log.length > MAX_LOG) bad("bad history");
  for (const e of log) { await verifyEntry(e, st, { notBefore }); ({ state: st, header } = await apply(st, e, header)); }
  return { state: st, header };
}

// What the page shows: owners with who added them, readers, a waiting deletion, linked CTIDs.
export function summary(st) {
  return { kids: st.kids, creator: st.creator, seq: st.seq, head: st.head, owners: Object.entries(st.owners).map(([tip, o]) => ({ tip_id: tip, kind: o.kind, added_by: o.added_by, at: o.at })), readers: Object.entries(st.readers).map(([tip, r]) => ({ tip_id: tip, by: r.by, at: r.at })), deletion: st.deletion, deleted: st.deleted, ctids: st.ctids };
}
