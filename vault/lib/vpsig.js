// Statements exchanged with VP's billing (VP: server/vault_billing.py): ML-DSA-65 over
// canon(body) with a FIPS 204 context, the signature in base64 with padding, as VP's Python
// decodes it strictly. base64url is taken too.
import { createHash } from "node:crypto";
import { sig } from "./pq.js";
import { te, canon, unb64 } from "./util.js";

export const sha256hex = (s) => createHash("sha256").update(typeof s === "string" ? s : Buffer.from(s)).digest("hex");
export function signStd(body, sk, ctx) { return { body, sig: Buffer.from(sig.sign(te.encode(canon(body)), sk, ctx)).toString("base64") }; }
function decodeSig(s) {
  if (typeof s !== "string" || s.length > 8000) return null;
  try { return /[-_]/.test(s) ? unb64(s.replace(/=+$/, "")) : /^[A-Za-z0-9+/]*={0,2}$/.test(s) ? new Uint8Array(Buffer.from(s, "base64")) : null; } catch { return null; }
}
export function verifyStd(stmt, pubs, ctx) {
  const b = decodeSig(stmt?.sig); if (!b || !stmt?.body || typeof stmt.body !== "object") return false;
  let m; try { m = te.encode(canon(stmt.body)); } catch { return false; }
  return pubs.some((p) => sig.verify(b, m, p, ctx));
}
// A public key from configuration: hex, base64 or base64url.
export function keyBytes(v) {
  v = String(v ?? "").trim(); if (!v) return null;
  if (/^[0-9a-fA-F]+$/.test(v) && v.length % 2 === 0) return new Uint8Array(Buffer.from(v, "hex"));
  return new Uint8Array(Buffer.from(v.replace(/-/g, "+").replace(/_/g, "/"), "base64"));
}
