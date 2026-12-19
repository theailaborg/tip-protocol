// Account keys (spec section 4). A random account master key (AMK) is wrapped once per
// passkey PRF output and once by the recovery code. Everything else is derived from or
// sealed under the AMK. No password ever opens it.
import { te, randomBytes, sha256, hkdf, gcmSeal, gcmOpen, b64, unb64, wipe, hex, canon, equal } from "./util.js";
import { kem, sig, CTX } from "./pq.js";
import { symKid } from "./format.js";

// ---- Recovery code: 256 random bits, 13 groups of 4 Crockford base32 letters + check group.
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export async function newRecoveryCode() {
  const raw = randomBytes(32);
  let bits = ""; for (const x of raw) bits += x.toString(2).padStart(8, "0");
  bits = bits.padEnd(260, "0");
  let s = ""; for (let i = 0; i < 260; i += 5) s += B32[parseInt(bits.slice(i, i + 5), 2)];
  const chk = hex((await sha256(raw)).subarray(0, 2)).toUpperCase();
  return { raw, text: s.match(/.{4}/g).join("-") + "-" + chk };
}
export async function parseRecoveryCode(text) {
  const norm = String(text).toUpperCase().replace(/[\s_]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  const parts = norm.split("-").filter(Boolean);
  if (parts.length !== 14) throw new Error("A recovery code has 14 groups.");
  const chk = parts.pop(); const s = parts.join("");
  if (s.length !== 52) throw new Error("A recovery code has 14 groups of 4 letters.");
  let bits = "";
  for (const ch of s) { const v = B32.indexOf(ch); if (v < 0) throw new Error("That code has a letter that is never used."); bits += v.toString(2).padStart(5, "0"); }
  if (!/^0+$/.test(bits.slice(256))) throw new Error("That code has a typo.");
  const raw = new Uint8Array(32); for (let i = 0; i < 32; i++) raw[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  if (hex((await sha256(raw)).subarray(0, 2)).toUpperCase() !== chk) throw new Error("That code has a typo.");
  return raw;
}
// Setup asks the person to type back two groups, so an unsaved code is caught on day one.
export function recoveryCheckGroups(text, pick = [2, 9]) { const g = text.split("-"); return pick.map((i) => ({ index: i, value: g[i] })); }

// ---- Account record: what every place stores, all of it encrypted.
async function wrapAmk(kekIkm, salt, label, amk, aad) {
  const iv = randomBytes(12);
  return { iv: b64(iv), ct: b64(await gcmSeal(await hkdf(kekIkm, salt, label), iv, amk, te.encode(aad))) };
}
async function unwrapAmk(kekIkm, salt, label, w, aad) { return gcmOpen(await hkdf(kekIkm, salt, label), unb64(w.iv), unb64(w.ct), te.encode(aad)); }

export const PRF_SALT_LABEL = "tip-vault-prf-v1"; // passed to WebAuthn PRF as the salt input; never the signing key's label

// The account record is signed by a key derived from the master key, so only someone who
// holds the master key can replace it (security review C1). Places refuse anything else.
export async function accountSigner(amk, salt, tipId) {
  const seed = await hkdf(amk, salt, "tip-vault account sig v1|" + tipId, 32);
  const k = sig.keygen(seed); wipe(seed); return k;
}
const recordBody = (r) => { const { sig: _s, library_state: _l, ...rest } = r; return rest; };
export function signAccount(record, acctSk) { record.sig = b64(sig.sign(te.encode(canon(recordBody(record))), acctSk, CTX.account)); return record; }
export function verifyAccountRecord(record) {
  try { return typeof record?.acct_pub === "string" && sig.verify(unb64(record.sig || ""), te.encode(canon(recordBody(record))), unb64(record.acct_pub), CTX.account); } catch { return false; }
}
async function resign(record, amk) {
  const k = await accountSigner(amk, unb64(record.salt), record.tip_id);
  record.epoch = (record.epoch ?? 1) + 1; signAccount(record, k.secretKey); wipe(k.secretKey); return record;
}

export async function createAccount(tipId, { passkeys, recoveryRaw }) {
  if (!passkeys?.length) throw new Error("at least one passkey");
  const amk = randomBytes(32), salt = randomBytes(32);
  const wraps = [];
  for (const pk of passkeys) wraps.push({ kind: "passkey", id: pk.id, ...(await wrapAmk(pk.prf, salt, "tip-vault-key-wrap-v1|" + tipId, amk, "amk|" + tipId + "|" + pk.id)) });
  wraps.push({ kind: "recovery", id: "recovery", ...(await wrapAmk(recoveryRaw, salt, "tip-vault-recovery-v1|" + tipId, amk, "amk|" + tipId + "|recovery")) });
  const k = kem.keygen();
  const idKey = await hkdf(amk, salt, "tip-vault identity seal v1|" + tipId);
  const iv = randomBytes(12);
  const signer = await accountSigner(amk, salt, tipId);
  const record = { v: 1, tip_id: tipId, salt: b64(salt), wraps, kem_pub: b64(k.publicKey), kem_sk: { iv: b64(iv), ct: b64(await gcmSeal(idKey, iv, k.secretKey, te.encode("kem|" + tipId))) }, epoch: 1, acct_pub: b64(signer.publicKey) };
  signAccount(record, signer.secretKey);
  wipe(idKey); wipe(k.secretKey); wipe(signer.secretKey);
  return { record, amk };
}

export async function unlockAccount(record, { passkey, recoveryRaw }) {
  const salt = unb64(record.salt);
  let amk;
  if (recoveryRaw) {
    const w = record.wraps.find((x) => x.kind === "recovery"); if (!w) throw new Error("no recovery wrap");
    amk = await unwrapAmk(recoveryRaw, salt, "tip-vault-recovery-v1|" + record.tip_id, w, "amk|" + record.tip_id + "|recovery");
  } else {
    const w = record.wraps.find((x) => x.kind === "passkey" && x.id === passkey.id); if (!w) throw new Error("this passkey is not enrolled");
    amk = await unwrapAmk(passkey.prf, salt, "tip-vault-key-wrap-v1|" + record.tip_id, w, "amk|" + record.tip_id + "|" + w.id);
  }
  // The record must be signed by the account key that comes from this same master key. A
  // place that re-signs a copy of the record with its own key (to swap the sharing key or the
  // wraps) is caught here (security review round 2, C1).
  const k = await accountSigner(amk, salt, record.tip_id);
  const mine = b64(k.publicKey) === record.acct_pub && verifyAccountRecord(record);
  wipe(k.secretKey);
  if (!mine) { wipe(amk); throw new Error("This vault record was not made with your vault key."); }
  return amk;
}

// Session keys derived from the AMK. The AMK itself can then be wiped.
export async function sessionKeys(record, amk) {
  const salt = unb64(record.salt);
  const ownerKey = await hkdf(amk, salt, "tip-vault owner key v1|" + record.tip_id);
  const idKey = await hkdf(amk, salt, "tip-vault identity seal v1|" + record.tip_id);
  const kemSk = await gcmOpen(idKey, unb64(record.kem_sk.iv), unb64(record.kem_sk.ct), te.encode("kem|" + record.tip_id));
  wipe(idKey);
  // The sharing public key is rebuilt from the secret, never taken from the record.
  const kemPub = kem.publicOf(kemSk);
  if (record.kem_pub && b64(kemPub) !== record.kem_pub) { wipe(kemSk); throw new Error("The sharing key in this vault record does not match its secret."); }
  return {
    owner: { type: "sym", key: ownerKey, kid: await symKid(ownerKey) },
    shareIdentity: { type: "xwing", pub: kemPub, sk: kemSk, kid: "xw:" + b64((await sha256(kemPub)).subarray(0, 16)) },
  };
}

export async function addPasskey(record, amk, passkey) {
  if (record.wraps.some((w) => w.id === passkey.id)) throw new Error("already enrolled");
  const salt = unb64(record.salt);
  record.wraps.push({ kind: "passkey", id: passkey.id, ...(await wrapAmk(passkey.prf, salt, "tip-vault-key-wrap-v1|" + record.tip_id, amk, "amk|" + record.tip_id + "|" + passkey.id)) });
  return resign(record, amk);
}
export async function removePasskey(record, id, amk) {
  if (record.wraps.filter((w) => w.kind === "passkey" && w.id !== id).length === 0 && !record.wraps.some((w) => w.kind === "recovery")) throw new Error("would leave no way in");
  record.wraps = record.wraps.filter((w) => w.id !== id);
  return resign(record, amk);
}
export async function replaceRecoveryCode(record, amk, newRaw) {
  const salt = unb64(record.salt);
  record.wraps = record.wraps.filter((w) => w.kind !== "recovery");
  record.wraps.push({ kind: "recovery", id: "recovery", ...(await wrapAmk(newRaw, salt, "tip-vault-recovery-v1|" + record.tip_id, amk, "amk|" + record.tip_id + "|recovery")) });
  return resign(record, amk);
}

// ---- Device key: short-lived ML-DSA-65 key the TIP-ID certifies once per session.
// The certificate is built by the identity side from this fixed template only.
export const DEVICE_CERT_MAX_MS = 12 * 3600 * 1000;
export function deviceCertBody({ tipId, devicePub, identityPub, now, ttlMs = DEVICE_CERT_MAX_MS }) {
  if (ttlMs > DEVICE_CERT_MAX_MS) throw new Error("a device certificate lasts at most 12 hours");
  return { t: "tip-vault-device-cert", v: 1, tip_id: tipId, device_pub: b64(devicePub), identity_pub_sha256: null, not_before: now, not_after: now + ttlMs, scope: ["requests", "receipts", "grants", "library", "tombstones", "headers", "vault-key"], _identity_pub: identityPub };
}
// A short certificate for deleting for good. The TIP-ID side issues it only right after a fresh
// fingerprint or face check, for the device key already in use, for at most 10 minutes. It
// carries the usual scopes plus "erase", which lib/state.js requires for a deletion for good.
export const ERASE_CERT_MAX_MS = 10 * 60 * 1000;
export function eraseCertBody({ tipId, devicePub, identityPub, now, ttlMs = ERASE_CERT_MAX_MS }) {
  if (ttlMs > ERASE_CERT_MAX_MS) throw new Error("an erase certificate lasts at most 10 minutes");
  const b = deviceCertBody({ tipId, devicePub, identityPub, now, ttlMs });
  return { ...b, scope: [...b.scope, "erase"] };
}
export async function certifyErase({ tipId, devicePub, identityPub, identitySk, now, ttlMs }) {
  const body = await finalizeDeviceCertBody(eraseCertBody({ tipId, devicePub, identityPub, now, ttlMs }));
  return { body, sig: b64(sig.sign(te.encode(canon(body)), identitySk, CTX.deviceCert)) };
}
export async function finalizeDeviceCertBody(body) {
  const b = { ...body, identity_pub_sha256: b64(await sha256(body._identity_pub)) }; delete b._identity_pub; return b;
}
export async function certifyDevice({ tipId, devicePub, identityPub, identitySk, now, ttlMs }) {
  const body = await finalizeDeviceCertBody(deviceCertBody({ tipId, devicePub, identityPub, now, ttlMs }));
  return { body, sig: b64(sig.sign(te.encode(canon(body)), identitySk, CTX.deviceCert)) };
}
export async function verifyDeviceCert(cert, identityPub, now) {
  const b = cert?.body;
  if (!b || b.t !== "tip-vault-device-cert" || b.v !== 1) return { ok: false, why: "not a device certificate" };
  if (!equal(unb64(b.identity_pub_sha256), await sha256(identityPub))) return { ok: false, why: "certificate is for another key" };
  if (!(now >= b.not_before - 60000 && now <= b.not_after) || b.not_after - b.not_before > DEVICE_CERT_MAX_MS) return { ok: false, why: "certificate expired" };
  // The erase scope is only ever short (a fresh check): a long certificate carrying it is refused.
  if (Array.isArray(b.scope) && b.scope.includes("erase") && b.not_after - b.not_before > ERASE_CERT_MAX_MS) return { ok: false, why: "an erase certificate lasts at most 10 minutes" };
  if (!sig.verify(unb64(cert.sig), te.encode(canon(b)), identityPub, CTX.deviceCert)) return { ok: false, why: "bad certificate signature" };
  return { ok: true, devicePub: unb64(b.device_pub), tipId: b.tip_id, scope: b.scope };
}

// ---- Vault public key entry for the key directory, bound to the full ML-DSA public key.
// Signed either by the identity key directly, or (one fingerprint per session) by the
// device key, with the device certificate attached so the chain reaches the identity key.
export async function vaultKeyEntry({ tipId, identityPub, identitySk, deviceSk, cert, kemPub, version, now }) {
  const body = { t: "tip-vault-key", v: 1, tip_id: tipId, identity_pub_sha256: b64(await sha256(identityPub)), kem_pub: b64(kemPub), version, created_at: now };
  if (deviceSk) return { body, sig: b64(sig.sign(te.encode(canon(body)), deviceSk, CTX.vaultKey)), cert };
  return { body, sig: b64(sig.sign(te.encode(canon(body)), identitySk, CTX.vaultKey)) };
}
export async function verifyVaultKeyEntry(e, identityPub) {
  if (e?.body?.t !== "tip-vault-key") return false;
  if (!equal(unb64(e.body.identity_pub_sha256), await sha256(identityPub))) return false;
  let signer = identityPub;
  if (e.cert) {
    const v = await verifyDeviceCert(e.cert, identityPub, e.body.created_at);
    if (!v.ok || v.tipId !== e.body.tip_id || !v.scope.includes("vault-key")) return false;
    signer = v.devicePub;
  }
  return sig.verify(unb64(e.sig), te.encode(canon(e.body)), signer, CTX.vaultKey);
}
