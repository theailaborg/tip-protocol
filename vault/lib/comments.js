// Comments on a file (SPEC section 23). Anyone who can open the file holds its file key, and the
// comment key is derived from it, so they can read and write comments; the audit service and
// places keep only sealed text, and see who commented on which file, when, and how long it is.
import { te, td, b64, unb64, hkdf, gcmSeal, gcmOpen, randomBytes, concat, wipe } from "./util.js";

export const COMMENT_ID_RE = /^[A-Za-z0-9_-]{22}$/;
export const COMMENT_TEXT_MAX = 4000;           // characters (Unicode code points), after cleaning
export const COMMENT_CT_MAX = 24 * 1024;       // bytes of iv || ciphertext
export const COMMENTS_PER_FILE = 500;          // live comments on one file
export const COMMENTS_PER_DAY = 200;           // comments one person adds in one UTC day
export const COMMENT_TOMBSTONES_PER_FILE = 1000; // removed comments a file keeps as tombstones (the oldest go)
export const COMMENTS_PAGE = 200, COMMENTS_PAGE_MAX = 1000; // comments in one answer

export const newCommentId = () => b64(randomBytes(16));

// Trimmed, with control characters taken out except line breaks ("\r\n" becomes "\n").
export function cleanCommentText(s) {
  return String(s ?? "").replace(/\r\n?/g, "\n").replace(/[\u0000-\u0009\u000B-\u001F\u007F-\u009F]/g, "").trim();
}
export function checkCommentText(s) {
  const t = cleanCommentText(s); const n = [...t].length;
  if (n < 1) throw Object.assign(new Error("A comment needs some text."), { status: 400 });
  if (n > COMMENT_TEXT_MAX) throw Object.assign(new Error(`A comment is at most ${COMMENT_TEXT_MAX.toLocaleString("en-US")} characters.`), { status: 400 });
  return t;
}

// HKDF-SHA-256 of the file key, salted with the file id.
export const commentKey = (fk, objectId) => hkdf(fk, te.encode(objectId), "tip-vault comments v1", 32);
const aad = ({ object_id, comment_id, by, at, parent }) => te.encode(`tip-vault comment v1|${object_id}|${comment_id}|${by}|${at}|${parent ?? ""}`);

// ct: base64url of iv(12) || AES-256-GCM(key, iv, JSON {text}, aad).
export async function sealComment(key, fields, text) {
  const iv = randomBytes(12);
  const pt = te.encode(JSON.stringify({ text: checkCommentText(text) }));
  try { return b64(concat(iv, await gcmSeal(key, iv, pt, aad(fields)))); } finally { wipe(pt); }
}
// The text, or throws if the bytes or the fields they were sealed with were changed.
export async function openComment(key, fields, ct) {
  const raw = unb64(ct); if (raw.length < 12 + 16 + 1) throw new Error("bad comment");
  const body = JSON.parse(td.decode(await gcmOpen(key, raw.subarray(0, 12), raw.subarray(12), aad(fields))));
  if (!body || typeof body.text !== "string" || Object.keys(body).length !== 1) throw new Error("bad comment");
  const n = [...body.text].length; if (n < 1 || n > COMMENT_TEXT_MAX || body.text !== cleanCommentText(body.text)) throw new Error("bad comment");
  return body.text;
}
// Decoded size of a ct string, or -1 when it is not base64url.
export function commentCtBytes(ct) {
  if (typeof ct !== "string" || ct.length > Math.ceil((COMMENT_CT_MAX * 4) / 3) + 4) return -1;
  try { return unb64(ct).length; } catch { return -1; }
}
