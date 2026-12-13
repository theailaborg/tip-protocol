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
export const grant = make("tip-vault-grant", CTX.grant);             // owner: who may open
export const headerUpdate = make("tip-vault-header", CTX.header);    // owner or grantee: new stanza list
export const library = make("tip-vault-library", CTX.library);       // owner: list of files + counter
export const tombstone = make("tip-vault-tombstone", CTX.tombstone); // owner: delete
export const placeRoot = make("tip-vault-place", CTX.place);         // audit service: per-copy root
export const checkpoint = make("tip-vault-checkpoint", CTX.checkpoint); // key log operator
export const witnessSig = make("tip-vault-witness", CTX.witness);    // outside witness
export const selfLock = make("tip-vault-self-lock", CTX.selfLock);   // grantee: its own symmetric lock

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

// A grant with perms "none" is a signed removal. The newest statement per recipient wins.
export const grantActive = (g) => g?.body?.perms === "read";
export function newestGrants(list) {
  const by = new Map();
  for (const g of list) { if (!g?.grant?.body || !Number.isSafeInteger(g.grant.body.issued_at)) continue; const k = g.grant.body.to_tip_id; const cur = by.get(k); if (!cur || g.grant.body.issued_at > cur.grant.body.issued_at) by.set(k, g); }
  return [...by.values()];
}
