// Request links (SPEC section 22): a person asks for files; people without a TIP-ID upload them,
// encrypted on their own device to that person's sharing key (X-Wing: ML-KEM-768 + X25519), so
// only that person can open them. Uploads wait in quarantine at one place until the person
// accepts (their device stores the file anew as their own) or declines, or 14 days pass.
//   https://vault.theailab.org/drop#<request id>
import * as F from "./format.js";
import { b64, unb64, te, sha256 } from "./util.js";
import { createLeafBuilder, levelsFromLeaves, rootOf, segmentHash } from "./merkle.js";

export const DROP_ID_RE = /^[A-Za-z0-9_-]{22}$/;
export const DROP_MAX_MS = 30 * 86400e3;             // a request link lasts at most 30 days
export const DROP_MAX_BUDGET = 10 * 2 ** 30;         // what one request link takes in all
export const DROP_MAX_FILES = 500;
export const DROPS_PER_PERSON = 50;                  // open request links one person may have
export const DROP_PASS_MS = 3 * 3600e3;              // time to finish one upload
export const QUARANTINE_MS = 14 * 86400e3;           // an upload waits this long for the OK
export const DROP_TITLE_MAX = 120;
export const DROP_MAX_FILE = 2 * 2 ** 30;            // one file: what a browser can open and store again

async function j(r) { let o = null; try { o = await r.json(); } catch {} if (!r.ok) throw Object.assign(new Error(o?.error ?? r.statusText), { status: r.status }); return o; }
export async function dropInfo({ coordUrl, id, fetchImpl = fetch }) { return j(await fetchImpl(`${coordUrl}/v1/drop/${id}`)); }

// One file from someone without a TIP-ID. readData(start, end) returns plaintext bytes, so a
// large file is read in pieces. meta: name, type, size and the sender's own note (unverified).
export async function sendDrop({ coordUrl, id, info, placeUrls, length, readData, meta = {}, onProgress = null, fetchImpl = fetch }) {
  const ownerKey = unb64(info.owner_kem);
  const { header, ctx, plan: p } = await F.createFile(length, [await F.kemRecipient(ownerKey)], { owner: info.owner });
  try {
    const oid = await F.objectId(header);
    const post = (url, body, pass) => fetchImpl(url, { method: "POST", headers: { "content-type": "application/json", ...(pass ? { "x-tip-vault-drop-pass": pass } : {}) }, body: JSON.stringify(body) }).then(j);
    const st = await post(`${coordUrl}/v1/drop/${id}/start`, { object_id: oid, stored_len: p.storedLen, n: p.n });
    const base = placeUrls[st.place_id]; if (!base) throw new Error("This upload's place is not known here. Reload the page.");
    const pass = b64(te.encode(JSON.stringify(st.pass)));
    const record = await F.sealRecord(ctx, { ...meta, via: "request", request_id: id });
    await post(`${base}/v1/vault/drops`, { object_id: oid, header, record, n: p.n, stored_len: p.storedLen }, pass);
    const sealer = await F.placeSealer(await F.placeKeyRaw(ctx, 0));
    const storedLeaves = createLeafBuilder(), table = new Uint8Array(32 * p.n);
    const put = async (path, bytes) => { const r = await fetchImpl(`${base}${path}`, { method: "PUT", headers: { "content-type": "application/octet-stream", "x-tip-vault-drop-pass": pass }, body: bytes }); await j(r); };
    for (let i = 0; i < p.n; i++) {
      const ct = await F.sealSegment(ctx, i, p.n, await F.bodySegment(p, i, length, readData));
      table.set(await segmentHash(i, ct), 32 * i);
      const stored = await sealer(i, ct); await storedLeaves.push(stored);
      await put(`/v1/vault/drops/${oid}/segments/${i}`, stored);
      onProgress?.({ done: i + 1, total: p.n });
    }
    await put(`/v1/vault/drops/${oid}/table`, table);
    await post(`${base}/v1/vault/drops/${oid}/complete`, { place_root: b64(await rootOf(await levelsFromLeaves(await storedLeaves.finish()))) }, pass);
    await post(`${coordUrl}/v1/drop/${id}/done`, { object_id: oid });
    return { object_id: oid };
  } finally { F.wipeContext(ctx); }
}
