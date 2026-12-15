// Checking one entry of a file's history: the owner's signed change, the device certificate
// that signed it (checked against the TIP-ID key valid at the change's own time), and the
// audit service's countersignature that puts it in order.
import { change as CHANGE, seqSig as SEQ } from "./signed.js";
import { verifyDeviceCert } from "./keys.js";
import { changeHash, StateError } from "./state.js";
import { MAX_SKEW_MS } from "./request.js";
import { asRing } from "./rotation.js";

// auditPub: the audit service's key, or its key ring; an order is checked against the keys that
// were valid when it was signed (seq.at), so a rotation never breaks an old history.
export function makeEntryVerifier({ identityAt, auditPub }) {
  const ring = auditPub ? asRing("audit", auditPub) : null;
  // notBefore: when the file was stored (the owner's receipt). A change cannot predate it, and
  // the audit service must have put it in order within minutes of when it was made, so an old
  // device key cannot sign a backdated change even if the audit service were fooled.
  return async function verifyEntry(e, _st, { notBefore = null } = {}) {
    const b = e?.change?.body;
    if (!b || !e.cert || !e.seq?.body) throw new StateError("incomplete history entry");
    if (!Number.isSafeInteger(b.at) || !Number.isSafeInteger(e.seq.body.at) || Math.abs(e.seq.body.at - b.at) > MAX_SKEW_MS) throw new StateError("a change was put in order long after it was made");
    if (notBefore != null && b.at < notBefore - MAX_SKEW_MS) throw new StateError("a change is dated before the file was stored");
    let pub; try { pub = await identityAt(b.by, b.at); } catch { throw Object.assign(new Error("The TIP-ID that made a change could not be checked right now."), { status: 503 }); }
    const v = await verifyDeviceCert(e.cert, pub, b.at);
    if (!v.ok || v.tipId !== b.by) throw new StateError("a change is not signed by the owner it names");
    if (!CHANGE.verify(e.change, v.devicePub)) throw new StateError("a change signature does not verify");
    const s = e.seq.body;
    if (!ring || !ring.verifyAt(e.seq.body.at, (pub) => SEQ.verify(e.seq, pub)) || s.object_id !== b.object_id || s.seq !== b.seq || s.change_hash !== await changeHash(e.change)) throw new StateError("a change was not put in order by the audit service");
    return v;
  };
}

// The audit service's countersignature over one change.
export async function sequence(change, auditSk, now) {
  return SEQ.sign({ t: "tip-vault-seq", v: 1, object_id: change.body.object_id, seq: change.body.seq, change_hash: await changeHash(change), at: now }, auditSk);
}
