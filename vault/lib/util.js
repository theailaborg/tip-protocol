// TIP Vault shared helpers. Runs unchanged in browsers and in Node 24+ (WebCrypto only).
const subtle = globalThis.crypto.subtle;
export const te = new TextEncoder();
export const td = new TextDecoder();

// getRandomValues fills at most 65,536 bytes per call (WebCrypto rule), so fill in pieces.
export function randomBytes(n) {
  const b = new Uint8Array(n);
  for (let o = 0; o < n; o += 65536) globalThis.crypto.getRandomValues(b.subarray(o, Math.min(n, o + 65536)));
  return b;
}

export function concat(...parts) {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function equal(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function wipe(b) { if (b instanceof Uint8Array) b.fill(0); }

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
export function b64(bytes) {
  let s = "", i = 0;
  for (; i + 2 < bytes.length; i += 3) { const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2]; s += B64[n >> 18] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63]; }
  if (i < bytes.length) { const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8); s += B64[n >> 18] + B64[(n >> 12) & 63]; if (i + 1 < bytes.length) s += B64[(n >> 6) & 63]; }
  return s;
}
export function unb64(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad base64url");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4)); let o = 0, buf = 0, bits = 0;
  for (const ch of s) { buf = (buf << 6) | B64.indexOf(ch); bits += 6; if (bits >= 8) { bits -= 8; out[o++] = (buf >> bits) & 255; } }
  return out.subarray(0, o);
}
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export function unhex(s) { if (!/^([0-9a-f]{2})*$/i.test(s)) throw new Error("bad hex"); const o = new Uint8Array(s.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16); return o; }

// Canonical JSON: sorted keys, no whitespace, no undefined. Only strings, finite integers,
// booleans, null, arrays and plain objects are allowed, so every party hashes the same bytes.
export function canon(v) {
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") { if (!Number.isSafeInteger(v)) throw new Error("canon: only safe integers"); return String(v); }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  }
  throw new Error("canon: unsupported type " + typeof v);
}

// Strict JSON for anything that carries a signed statement (spec section 8): the same value
// space as canon(). A duplicate key, a number that is not a safe integer (1.0, 1e3, -0, 2^53)
// or a lone surrogate is refused, so two parsers can never read one message two ways.
const RUN = /[^"\\\u0000-\u001f]*/y;
export function parseStrict(text) {
  if (typeof text !== "string") text = td.decode(text);
  let i = 0, depth = 0;
  const fail = (why) => { throw new Error("strict JSON: " + why + " at " + i); };
  const ws = () => { while (i < text.length && " \t\n\r".includes(text[i])) i++; };
  function str() {
    let out = ""; i++;
    for (;;) {
      if (i >= text.length) fail("unterminated string");
      const c = text.charCodeAt(i);
      if (c === 34) { i++; break; }
      if (c < 32) fail("control character in string");
      if (c !== 92) { RUN.lastIndex = i; RUN.test(text); out += text.slice(i, RUN.lastIndex); i = RUN.lastIndex; continue; }
      const e = text[i + 1]; i += 2;
      if (e === "u") { if (!/^[0-9a-fA-F]{4}$/.test(text.slice(i, i + 4))) fail("bad escape"); out += String.fromCharCode(parseInt(text.slice(i, i + 4), 16)); i += 4; }
      else { const m = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" }[e]; if (m == null) fail("bad escape"); out += m; }
    }
    if (!out.isWellFormed()) fail("lone surrogate");
    return out;
  }
  function value() {
    ws(); const c = text[i];
    if (c === "{" || c === "[") { if (++depth > 64) fail("nested too deeply"); }
    if (c === "{") {
      i++; const o = {}; ws();
      if (text[i] === "}") { i++; depth--; return o; }
      for (;;) {
        ws(); if (text[i] !== '"') fail("expected key");
        const k = str(); if (Object.hasOwn(o, k)) fail("duplicate key " + JSON.stringify(k));
        ws(); if (text[i++] !== ":") fail("expected colon");
        Object.defineProperty(o, k, { value: value(), enumerable: true, writable: true, configurable: true });
        ws(); if (text[i] === ",") { i++; continue; } if (text[i] === "}") { i++; depth--; return o; } fail("expected , or }");
      }
    }
    if (c === "[") {
      i++; const a = []; ws();
      if (text[i] === "]") { i++; depth--; return a; }
      for (;;) { a.push(value()); ws(); if (text[i] === ",") { i++; continue; } if (text[i] === "]") { i++; depth--; return a; } fail("expected , or ]"); }
    }
    if (c === '"') return str();
    for (const [w, v] of [["true", true], ["false", false], ["null", null]]) if (text.startsWith(w, i)) { i += w.length; return v; }
    const m = /^-?(0|[1-9][0-9]*)([.eE][-+0-9.eE]*)?/.exec(text.slice(i, i + 40));
    if (!m) fail("unexpected character");
    if (m[2]) fail("only integers are allowed");
    const n = Number(m[0]); if (!Number.isSafeInteger(n) || Object.is(n, -0)) fail("only safe integers are allowed");
    i += m[0].length; return n;
  }
  const v = value(); ws(); if (i !== text.length) fail("trailing data");
  return v;
}

export async function sha256(data) { return new Uint8Array(await subtle.digest("SHA-256", typeof data === "string" ? te.encode(data) : data)); }

export async function hkdf(ikm, salt, info, len = 32) {
  const k = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: te.encode(info) }, k, len * 8));
}

export async function hmac(key, data) {
  const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, typeof data === "string" ? te.encode(data) : data));
}

export async function gcmKey(raw, usages = ["encrypt", "decrypt"]) { return subtle.importKey("raw", raw, "AES-GCM", false, usages); }
export async function gcmSeal(keyOrRaw, iv, pt, aad) {
  const k = keyOrRaw instanceof Uint8Array ? await gcmKey(keyOrRaw) : keyOrRaw;
  return new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, k, pt));
}
export async function gcmOpen(keyOrRaw, iv, ct, aad) {
  const k = keyOrRaw instanceof Uint8Array ? await gcmKey(keyOrRaw) : keyOrRaw;
  try { return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, k, ct)); }
  catch { throw new Error("authentication failed"); }
}

export async function ctrKey(raw) { return subtle.importKey("raw", raw, "AES-CTR", false, ["encrypt"]); }
export async function ctrXor(key, counterBlock, data) {
  return new Uint8Array(await subtle.encrypt({ name: "AES-CTR", counter: counterBlock, length: 32 }, key, data));
}

export function u64be(n) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; }
export function readU64be(b, off = 0) { const v = new DataView(b.buffer, b.byteOffset + off, 8).getBigUint64(0); if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("length too large"); return Number(v); }
