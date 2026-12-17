// A place on object storage, end to end through the gateway, offline (the in-memory backend
// from store-object.js counts every request). The segment table and thumbnail bound by the
// creator's receipt v2 are stored and served from the packed aux object, the place budget counts
// what is in the bucket and survives a restart, and a sampled audit reads each block with one
// ranged request. The whole place suite also runs on emulators (npm run test:s3, test:azure).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, person } from "./helpers.js";
import { createGateway } from "../server/gateway.js";
import { createObjectStore, memoryBackend, unpackAux } from "../server/store-object.js";
import { createClient } from "../lib/client.js";
import { sig } from "../lib/pq.js";
import { segmentTableHash, AUDIT_BLOCK } from "../lib/merkle.js";
import { randomBytes, b64, unb64, sha256 } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen();
const be = memoryBackend();
const dir = await mkdtemp(join(tmpdir(), "tip-vault-objgw-"));
const brake = { state: () => ({ engaged: false }), allowRepair: () => true, engaged: false, stop() {} };
const BUDGET = 3_000_000;
async function start(staging) {
  const store = createObjectStore(be, { stagingDir: join(dir, staging) });
  const gw = await createGateway({ dataDir: dir, store, placeId: "place-obj", region: "us-e", domain: "cloud-a", identity: book.resolver, quiet: true, sweepMs: 3600e3, brake, auditPub: auditSig.publicKey, placeBudgetBytes: BUDGET, purgeDelayMs: 0 });
  return { gw, place: { id: "place-obj", url: `http://127.0.0.1:${gw.port}` } };
}
let cur = await start("staging-a");
test.after(async () => { await cur.gw.close(); await rm(dir, { recursive: true, force: true }); });
const health = async () => (await fetch(`${cur.place.url}/v1/vault/health`)).json();
const ana = await person(book, "tip://id/US-a960000000000001");
const audit = createClient({ deviceSk: auditSig.secretKey, service: true });
const data = randomBytes(2_300_000); // three segments, several audit blocks
let up, used;

test("the segment table and thumbnail named in the receipt are stored in the aux object and served back", async () => {
  up = await ana.client.upload({ place: cur.place, slot: 0, length: data.length, readData: (a, b) => data.subarray(a, b), recipients: [ana.session.owner], meta: { name: "p.bin" }, thumb: randomBytes(4000) });
  const id = up.object_id;
  assert.deepEqual([...be.objs.keys()].filter((k) => k.includes(id)).sort(), [`aux/${id}`, `data/${id}`, `meta/${id}.json`]);
  const mt = await ana.client.call(cur.place, "GET", `/v1/vault/objects/${id}`);
  const aux = unpackAux(be.objs.get(`aux/${id}`).bytes);
  assert.equal(aux.layout.n, mt.n);
  assert.equal(await segmentTableHash(mt.n, aux.table), mt.receipt.body.seg_table, "the stored table is the one the receipt signs");
  const table = await ana.client.call(cur.place, "GET", `/v1/vault/objects/${id}/table`, null, { raw: true });
  assert.deepEqual(table, aux.table);
  const thumb = await ana.client.call(cur.place, "GET", `/v1/vault/objects/${id}/thumb`, null, { raw: true });
  assert.equal(b64(await sha256(thumb)), mt.receipt.body.thumb_hash, "the served thumbnail matches thumb_hash");
  assert.equal(mt.has_thumb, true);
  const got = await ana.client.download({ place: cur.place, id, identity: ana.session.owner });
  assert.deepEqual(got.data, data);
});

test("the place budget counts the bytes kept in the bucket, refuses past it, and is the same after a restart", async () => {
  const h = await health();
  used = h.storage.used_bytes;
  assert.ok(used >= be.objs.get(`data/${up.object_id}`).bytes.length, "at least the data object is counted");
  assert.equal(h.storage.budget_bytes, BUDGET);
  const big = randomBytes(1_000_000);
  await assert.rejects(ana.client.upload({ place: cur.place, slot: 0, length: big.length, readData: (a, b) => big.subarray(a, b), recipients: [ana.session.owner] }), (e) => e.status === 507);
  // A new gateway on the same bucket, with an empty staging folder, counts the same bytes.
  await cur.gw.close(); cur = await start("staging-b");
  assert.equal((await health()).storage.used_bytes, used);
  await assert.rejects(ana.client.upload({ place: cur.place, slot: 0, length: big.length, readData: (a, b) => big.subarray(a, b), recipients: [ana.session.owner] }), (e) => e.status === 507);
  const small = randomBytes(20_000);
  await ana.client.upload({ place: cur.place, slot: 0, length: small.length, readData: (a, b) => small.subarray(a, b), recipients: [ana.session.owner] });
  assert.ok((await health()).storage.used_bytes > used);
});

test("a sampled audit reads each block with one ranged request, and the blocks are the stored bytes", async () => {
  const id = up.object_id;
  const stored = be.objs.get(`data/${id}`).bytes;
  const nBlocks = Math.ceil(stored.length / AUDIT_BLOCK);
  const idx = [0, 16, nBlocks - 1]; // block 16 crosses the first segment edge
  const r0 = be.calls.range, g0 = be.calls.get;
  const a = await audit.call({ ...cur.place, aud: "place-obj" }, "GET", `/v1/vault/audit/${id}?idx=${idx.join(",")}`);
  assert.equal(a.n_blocks, nBlocks);
  for (const ans of a.answers) {
    const start = ans.i * AUDIT_BLOCK;
    assert.deepEqual(unb64(ans.block), stored.subarray(start, Math.min(start + AUDIT_BLOCK, stored.length)));
  }
  assert.equal(be.calls.range - r0, idx.length, "one ranged read per block");
  assert.ok(be.calls.get - g0 <= 2, "the whole data object is never fetched");
});
