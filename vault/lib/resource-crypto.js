// Sealing folder and file names on the device (SPEC section 18). Each folder and logical file has
// its own random item key. The name is AES-256-GCM under that key, padded to 256, 1,024 or 4,096
// bytes so its length says little. The item key is wrapped under the person's owner key (the
// symmetric key their vault already uses for their own files), bound to the item's kind and id.
// Sharing a folder later adds a post-quantum (X-Wing) wrap of the same key for each member.
import { b64, unb64, te, randomBytes, gcmSeal, gcmOpen, wipe } from "./util.js";

const BUCKETS = [256, 1024, 4096];
const MAX_NAME_BYTES = 1024;
const aadOf = (what, kind, id) => te.encode(`tip-vault ${what} v1|${kind}|${id}`);

export const newItemKey = () => randomBytes(32);

export async function sealName(itemKey, kind, id, meta) {
  const body = te.encode(JSON.stringify(meta));
  if (body.length > MAX_NAME_BYTES) throw new Error("That name is too long.");
  const size = BUCKETS.find((n) => n >= body.length + 4);
  const padded = new Uint8Array(size); new DataView(padded.buffer).setUint32(0, body.length); padded.set(body, 4);
  const iv = randomBytes(12);
  return { v: 1, iv: b64(iv), ct: b64(await gcmSeal(itemKey, iv, padded, aadOf("name", kind, id))) };
}
export async function openName(itemKey, kind, id, sealed) {
  const padded = await gcmOpen(itemKey, unb64(sealed.iv), unb64(sealed.ct), aadOf("name", kind, id));
  const n = new DataView(padded.buffer, padded.byteOffset).getUint32(0);
  if (n > padded.length - 4) throw new Error("bad sealed name");
  return JSON.parse(new TextDecoder().decode(padded.subarray(4, 4 + n)));
}
export async function wrapItemKey(ownerKey, kind, id, itemKey) {
  const iv = randomBytes(12);
  return { v: 1, iv: b64(iv), ct: b64(await gcmSeal(ownerKey, iv, itemKey, aadOf("item key", kind, id))) };
}
export async function unwrapItemKey(ownerKey, kind, id, wrapped) {
  return gcmOpen(ownerKey, unb64(wrapped.iv), unb64(wrapped.ct), aadOf("item key", kind, id));
}
export { wipe };
