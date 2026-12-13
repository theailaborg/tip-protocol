// Request signing (spec section 10). Every call to a vault place is signed by the device
// key, which carries a certificate from the TIP-ID. Places check time, nonce and scope.
import { te, canon, b64, unb64, sha256, randomBytes } from "./util.js";
import { sig, CTX } from "./pq.js";

export const MAX_SKEW_MS = 5 * 60 * 1000;

export async function requestDigest({ method, path, body, ts, nonce }) {
  const bh = b64(await sha256(body ?? new Uint8Array(0)));
  return te.encode(["TIPVAULT-REQ-V1", method.toUpperCase(), path, bh, String(ts), nonce].join("\n"));
}

export async function signRequest({ method, path, body, deviceSk, cert, now = Date.now() }) {
  const nonce = b64(randomBytes(16)), ts = now;
  const d = await requestDigest({ method, path, body, ts, nonce });
  return {
    "x-tip-vault-cert": b64(te.encode(canon(cert))),
    "x-tip-vault-ts": String(ts),
    "x-tip-vault-nonce": nonce,
    "x-tip-vault-sig": b64(sig.sign(d, deviceSk, CTX.request)),
  };
}

export function parseCertHeader(v) { return JSON.parse(new TextDecoder().decode(unb64(v))); }

export async function verifyRequestSig({ method, path, body, headers, devicePub, now = Date.now() }) {
  const ts = Number(headers["x-tip-vault-ts"]), nonce = headers["x-tip-vault-nonce"];
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > MAX_SKEW_MS) return { ok: false, why: "request time is off" };
  if (typeof nonce !== "string" || nonce.length < 16 || nonce.length > 64) return { ok: false, why: "bad nonce" };
  const d = await requestDigest({ method, path, body, ts, nonce });
  if (!sig.verify(unb64(headers["x-tip-vault-sig"] || ""), d, devicePub, CTX.request)) return { ok: false, why: "bad request signature" };
  return { ok: true, nonce, ts };
}
