// Request signing (spec section 10). Every call to a vault place is signed by the device
// key, which carries a certificate from the TIP-ID. Places check time, nonce and scope.
import { te, canon, b64, unb64, sha256, randomBytes, parseStrict } from "./util.js";
import { sig, CTX } from "./pq.js";

export const MAX_SKEW_MS = 5 * 60 * 1000;

// aud names the service the request is meant for (a place id, "audit" or "keylog"), so a
// place cannot replay an owner's request at another place.
// bodyHash: b64(SHA-256(body)), when the body has not been read yet (a place checks the
// signature over the headers first and reads the body only after that, review B, CR-B-9).
export async function requestDigest({ method, path, body, bodyHash, ts, nonce, aud }) {
  const bh = bodyHash ?? b64(await sha256(body ?? new Uint8Array(0)));
  return te.encode(["TIPVAULT-REQ-V2", String(aud ?? ""), method.toUpperCase(), path, bh, String(ts), nonce].join("\n"));
}

export async function signRequest({ method, path, body, deviceSk, cert, aud, now = Date.now() }) {
  const nonce = b64(randomBytes(16)), ts = now;
  const bodyHash = b64(await sha256(body ?? new Uint8Array(0)));
  const d = await requestDigest({ method, path, bodyHash, ts, nonce, aud });
  return {
    "x-tip-vault-body": bodyHash,
    "x-tip-vault-cert": b64(te.encode(canon(cert))),
    "x-tip-vault-ts": String(ts),
    "x-tip-vault-nonce": nonce,
    "x-tip-vault-sig": b64(sig.sign(d, deviceSk, CTX.request)),
    "x-tip-vault-aud": String(aud ?? ""),
  };
}

export function parseCertHeader(v) { return parseStrict(unb64(v)); }

export async function verifyRequestSig({ method, path, body, bodyHash, headers, devicePub, aud, now = Date.now() }) {
  const ts = Number(headers["x-tip-vault-ts"]), nonce = headers["x-tip-vault-nonce"];
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > MAX_SKEW_MS) return { ok: false, why: "request time is off" };
  if (typeof nonce !== "string" || nonce.length < 16 || nonce.length > 64) return { ok: false, why: "bad nonce" };
  if (aud != null && headers["x-tip-vault-aud"] !== String(aud)) return { ok: false, why: "request was meant for another service" };
  const d = await requestDigest({ method, path, body, bodyHash, ts, nonce, aud: headers["x-tip-vault-aud"] });
  if (!sig.verify(unb64(headers["x-tip-vault-sig"] || ""), d, devicePub, CTX.request)) return { ok: false, why: "bad request signature" };
  return { ok: true, nonce, ts };
}

// Cheap checks before a body is read: the signed headers exist and the time is close.
export function precheck(headers, now = Date.now()) {
  const ts = Number(headers["x-tip-vault-ts"]);
  if (!headers["x-tip-vault-sig"] || !headers["x-tip-vault-nonce"]) return "missing signature";
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > MAX_SKEW_MS) return "request time is off";
  return null;
}
