// Signed vault statements (spec section 8). Each kind has its own ML-DSA context, so a
// signature made for one purpose can never be replayed as another.
import { te, canon, b64, unb64, sha256 } from "./util.js";
import { sig, CTX } from "./pq.js";

function make(kind, ctx) {
  return {
    sign(body, sk) { if (body.t !== kind) throw new Error("wrong statement type"); return { body, sig: b64(sig.sign(te.encode(canon(body)), sk, ctx)) }; },
    verify(s, pub) { return !!s && s.body?.t === kind && sig.verify(unb64(s.sig), te.encode(canon(s.body)), pub, ctx); },
  };
}

export const receipt = make("tip-vault-receipt", CTX.receipt);       // owner: what was stored
export const library = make("tip-vault-library", CTX.library);       // owner: list of files + counter
export const tombstone = make("tip-vault-tombstone", CTX.tombstone); // owner: delete
export const placeRoot = make("tip-vault-place", CTX.place);         // audit service: per-copy root
export const checkpoint = make("tip-vault-checkpoint", CTX.checkpoint); // key log operator
export const witnessSig = make("tip-vault-witness", CTX.witness);    // outside witness
export const selfLock = make("tip-vault-self-lock", CTX.selfLock);   // reader or co-owner: its own symmetric lock
export const change = make("tip-vault-change", CTX.change);          // an owner: one change to a file's history
export const seqSig = make("tip-vault-seq", CTX.seq);                // audit service: puts a change in order
export const resourceChange = make("tip-vault-resource-change", CTX.resourceChange); // an owner: one change to a folder or logical file
export const resourceSeq = make("tip-vault-resource-seq", CTX.resourceSeq);           // audit service: puts a resource change in order
export const allowance = make("tip-vault-allowance", CTX.allowance);  // audit service: what one account may store
export const uploadTicket = make("tip-vault-upload-ticket", CTX.uploadTicket); // audit service: one file's first copy, at one place
export const linkStatement = make("tip-vault-link", CTX.linkStatement); // a creator: makes or revokes a share link (SPEC section 20)
export const linkPass = make("tip-vault-link-pass", CTX.linkPass);       // audit service: one place serves one file to a link holder, briefly
export const dropRequest = make("tip-vault-drop-request", CTX.dropRequest); // a person: asks for files through a request link (SPEC section 22)
export const dropPass = make("tip-vault-drop-pass", CTX.dropPass);       // audit service: one place takes one upload from a request link, briefly
export const comment = make("tip-vault-comment", CTX.comment);            // a person who can open a file: adds or removes a comment on it (SPEC section 23)
export const serviceDelete = make("tip-vault-service-delete", CTX.serviceDelete); // audit service: countersigns a billing deletion per file
export const payerDelete = make("tip-vault-payer-delete", CTX.payerDelete); // audit service: a file's payer deletes a file billed to them (SPEC section 19)
export const deletionReceipt = make("tip-vault-deletion-receipt", CTX.deletionReceipt); // audit service: tells an owner what was deleted

export async function headerHash(h) { return b64(await sha256("tip-vault header v1|" + canon(h))); }

// Library root: hash over the sorted list of (object id, header hash, deleted flag).
export async function libraryRoot(entries) {
  const rows = [...entries].sort((a, b) => (a.object_id < b.object_id ? -1 : 1)).map((e) => [e.object_id, e.header_hash, !!e.deleted]);
  return b64(await sha256("tip-vault library v1|" + canon(rows)));
}

// A device pins the highest library counter it has seen and never goes back.
export function acceptLibrary(pinned, state, ownerDevicePubOk) {
  if (!ownerDevicePubOk) throw new Error("bad owner signature");
  if (!Number.isSafeInteger(state.body.counter) || state.body.counter < (pinned ?? 0)) throw new Error("stale library state");
  return state.body.counter;
}
export const vaultErase = make("tip-vault-erase", CTX.vaultErase);        // an owner: delete my whole vault, or keep it after all (SPEC section 24)
export const accountErase = make("tip-vault-account-erase", CTX.accountErase); // audit service: a place deletes one account record, with the owner's request
export const erasureCertificate = make("tip-vault-erasure-certificate", CTX.erasureCertificate); // audit service: what was deleted, and what was kept
