// The object-storage place store (store-object.js) and the S3 request shape, offline: an
// in-memory backend that counts requests, and an S3 client whose HTTP handler records every
// request instead of sending it. The full place suite runs against emulators with
// `npm run test:s3` and `npm run test:azure`.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { createObjectStore, memoryBackend, packAux, unpackAux } from "../server/store-object.js";
import { s3Backend } from "../server/store-s3.js";
import { createStore } from "../server/store.js";
import { randomBytes } from "../lib/util.js";

const SEG = 1024 * 1024 + 16;
const ID = "AbCdEfGhIjKlMnOpQrStUv";
const meta = (over = {}) => ({ id: ID, owner: "tip://id/US-0123456789abcdef", stored_len: 0, state: "uploading", expires_at: Date.now() + 3600e3, ...over });

async function fixture(opts = {}) {
  const dir = await mkdtemp(join(tmpdir(), "tip-vault-objstore-"));
  const be = memoryBackend();
  const store = createObjectStore(be, { stagingDir: join(dir, "staging"), ...opts });
  await store.init();
  return { dir, be, store, close: () => rm(dir, { recursive: true, force: true }) };
}

test("a stored file becomes one data object plus one packed aux object; segments are read by range", async () => {
  const f = await fixture();
  try {
    const segs = [randomBytes(SEG), randomBytes(SEG), randomBytes(300_000)];
    const all = Buffer.concat(segs);
    await f.store.putMeta(ID, meta({ stored_len: all.length }));
    // Segments arrive out of order, as parallel uploads do.
    for (const i of [2, 0, 1]) await f.store.putSegment(ID, i, segs[i]);
    await f.store.putTable(ID, randomBytes(96)); await f.store.putThumb(ID, randomBytes(12 + 16384 + 16));
    const before = { ...f.be.calls };
    assert.deepEqual(await f.store.getSegment(ID, 1), segs[1], "reads come from staging while uploading");
    assert.equal(f.be.calls.range, before.range, "no bucket read while uploading");
    await f.store.putLeaves(ID, randomBytes(32 * 37));
    await f.store.putMeta(ID, meta({ stored_len: all.length, state: "stored" }));
    const keys = [...f.be.objs.keys()].sort();
    assert.deepEqual(keys, [`aux/${ID}`, `data/${ID}`, `meta/${ID}.json`], "three objects for the whole file");
    assert.equal(f.be.objs.get(`data/${ID}`).tier, "cool");
    assert.equal(f.be.objs.get(`data/${ID}`).bytes.length, all.length);
    assert.equal(f.be.calls.putData, 1, "the data object is written once");
    assert.deepEqual(await readdir(join(f.dir, "staging")), [], "staging is cleared once stored");
    const r0 = f.be.calls.range;
    for (let i = 0; i < 3; i++) assert.deepEqual(await f.store.getSegment(ID, i), segs[i]);
    assert.equal(f.be.calls.range - r0, 3, "one ranged read per segment");
    assert.equal(await f.store.getSegment(ID, 3), null);
    // An audit block across a segment edge is one ranged read.
    const start = 15 * 65536, end = 16 * 65536 + 100; const r1 = f.be.calls.range;
    assert.deepEqual(await f.store.readRange(ID, start, end), new Uint8Array(all.subarray(start, end)));
    assert.equal(f.be.calls.range - r1, 1);
    assert.equal(await f.store.readRange(ID, 0, all.length + 1), null, "no read past the end");
    assert.equal((await f.store.getTable(ID)).length, 96);
    assert.equal((await f.store.getLeaves(ID)).length, 32 * 37);
    assert.equal(await f.store.segmentCount(ID), 3);
  } finally { await f.close(); }
});

test("a file under the size floor stays on the hot tier, and the aux object round-trips", async () => {
  const f = await fixture();
  try {
    await f.store.putMeta(ID, meta());
    await f.store.putSegment(ID, 0, randomBytes(4096));
    await f.store.putMeta(ID, meta({ state: "stored" }));
    assert.equal(f.be.objs.get(`data/${ID}`).tier, "hot", "below 128 KiB a cool tier would bill 128 KiB");
    assert.equal(await f.store.getThumb(ID), null);
    const a = unpackAux(packAux({ n: 1, size: 5, stride: 5 }, { table: new Uint8Array([1, 2]), thumb: null, leaves: new Uint8Array(32) }));
    assert.deepEqual([...a.table], [1, 2]); assert.equal(a.thumb, null); assert.equal(a.leaves.length, 32); assert.equal(a.layout.size, 5);
  } finally { await f.close(); }
});

test("writing to a stored file rewrites its one data object; delete removes every object", async () => {
  const f = await fixture();
  try {
    const segs = [randomBytes(SEG), randomBytes(200_000)];
    await f.store.putMeta(ID, meta());
    for (let i = 0; i < 2; i++) await f.store.putSegment(ID, i, segs[i]);
    await f.store.putMeta(ID, meta({ state: "stored" }));
    const bad = segs[0].slice(); bad[10] ^= 1;
    await f.store.putSegment(ID, 0, bad);
    assert.deepEqual(await f.store.getSegment(ID, 0), bad);
    assert.deepEqual(await f.store.getSegment(ID, 1), segs[1]);
    assert.equal([...f.be.objs.keys()].filter((k) => k.startsWith("data/")).length, 1);
    await f.store.deleteObjectData(ID);
    assert.equal(f.be.objs.size, 0);
    assert.equal(await f.store.getSegment(ID, 0), null);
    assert.equal(await f.store.getMeta(ID), null);
  } finally { await f.close(); }
});

test("a restarted store rebuilds its indexes from the bucket; the sweep reads only files that are due", async () => {
  const f = await fixture();
  try {
    await f.store.putMeta(ID, meta());
    await f.store.putSegment(ID, 0, randomBytes(1000));
    await f.store.putMeta(ID, meta({ state: "stored", stored_len: 1000 }));
    const other = "ZyXwVuTsRqPoNmLkJiHgFe";
    await f.store.putMeta(other, meta({ id: other, state: "deleted", purge_after: Date.now() - 1 }));
    await f.store.putAccount("tip://id/US-0123456789abcdef", { a: 1 });
    await f.store.putTombstone(other, { at: 1 });
    const again = createObjectStore(f.be, { stagingDir: join(f.dir, "staging") });
    await again.init();
    assert.deepEqual(again.ownerObjects("tip://id/US-0123456789abcdef").map((x) => x.id).sort(), [ID, other].sort());
    assert.deepEqual(again.sweepCandidates(Date.now()), [other]);
    assert.deepEqual(await again.getAccount("tip://id/US-0123456789abcdef"), { a: 1 });
    assert.deepEqual(await again.getTombstone(other), { at: 1 });
    assert.equal((await again.getSegment(ID, 0)).length, 1000);
  } finally { await f.close(); }
});

// An S3 client that records each request and answers like S3 would.
function recordingS3(opts) {
  const reqs = [];
  const xml = (s) => Readable.from([Buffer.from(`<?xml version="1.0" encoding="UTF-8"?>${s}`)]);
  const requestHandler = {
    metadata: { handlerProtocol: "http/1.1" },
    async handle(req) {
      const q = req.query ?? {};
      let body = req.body; const chunks = [];
      if (body && typeof body[Symbol.asyncIterator] === "function") { for await (const c of body) chunks.push(Buffer.from(c)); } else if (body) chunks.push(Buffer.from(body));
      reqs.push({ method: req.method, path: req.path, query: q, headers: req.headers, size: Buffer.concat(chunks).length });
      let out = Readable.from([]); const headers = { etag: '"e"' };
      if (req.method === "POST" && "uploads" in q) out = xml(`<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><UploadId>U1</UploadId></InitiateMultipartUploadResult>`);
      else if (req.method === "POST" && q.uploadId) out = xml(`<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><ETag>"e"</ETag></CompleteMultipartUploadResult>`);
      else if (req.method === "GET") { const r = /bytes=(\d+)-(\d+)/.exec(req.headers.range ?? req.headers.Range ?? ""); const n = r ? Number(r[2]) - Number(r[1]) + 1 : 3; out = Readable.from([Buffer.alloc(n, 7)]); headers["content-length"] = String(n); }
      return { response: { statusCode: 200, headers, body: out } };
    },
    updateHttpClientConfig() {}, httpHandlerConfigs() { return {}; },
  };
  const be = s3Backend({ bucket: "b", region: "us-east-1", prefix: "vault/p1/", credentials: { accessKeyId: "test", secretAccessKey: "test" }, requestHandler, ...opts });
  return { be, reqs };
}

test("S3: the storage class, the 7-day lock and multipart parts are on the wire; reads use Range", async () => {
  const MiB = 1024 * 1024;
  const { be, reqs } = recordingS3({ storageClass: "GLACIER_IR", partBytes: 5 * MiB, lockMode: "COMPLIANCE", lockDays: 7 });
  const data = randomBytes(12 * MiB);
  await be.putData("data/x", () => Readable.from([data]), data.length, { hot: false });
  const create = reqs.find((r) => r.method === "POST" && "uploads" in r.query);
  assert.ok(create, "a multipart upload");
  const h = (r, k) => r.headers[k] ?? r.headers[k.toLowerCase()];
  assert.equal(h(create, "x-amz-storage-class"), "GLACIER_IR");
  assert.equal(h(create, "x-amz-object-lock-mode"), "COMPLIANCE");
  assert.equal(h(create, "x-amz-server-side-encryption"), "AES256", "SSE-S3 asked for explicitly, never KMS");
  const until = Date.parse(h(create, "x-amz-object-lock-retain-until-date"));
  assert.ok(Math.abs(until - (Date.now() + 7 * 86400e3)) < 60e3, "locked for 7 days");
  assert.ok(create.path.endsWith("/vault/p1/data/x"), "the key carries the prefix");
  const parts = reqs.filter((r) => r.method === "PUT" && r.query.partNumber);
  assert.equal(parts.length, 3, "12 MiB in 5 MiB parts is 3 parts, one object");
  assert.equal(parts.reduce((a, p) => a + p.size, 0), data.length);
  reqs.length = 0;
  await be.putSmall("meta/x.json", new Uint8Array(10), "application/json");
  assert.equal(h(reqs[0], "x-amz-storage-class"), "STANDARD", "small records stay on the hot class");
  assert.equal(h(reqs[0], "x-amz-object-lock-mode"), undefined, "records that change are not locked");
  assert.equal(h(reqs[0], "x-amz-server-side-encryption"), "AES256");
  reqs.length = 0;
  const b = await be.getRange("data/x", 65536, 131072);
  assert.equal(b.length, 65536);
  assert.equal(h(reqs[0], "range"), "bytes=65536-131071");
});

test("the factory picks fs by default and refuses unknown backends, classes and plain-http endpoints", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tip-vault-factory-"));
  try {
    const s = await createStore({ env: {}, dataDir: dir });
    assert.equal(s.backend, undefined, "local disk");
    await assert.rejects(createStore({ env: { VAULT_STORE: "ftp" }, dataDir: dir }), /fs, s3 or azure/);
    await assert.rejects(createStore({ env: { VAULT_STORE: "s3", VAULT_S3_BUCKET: "b", VAULT_S3_STORAGE_CLASS: "DEEP_ARCHIVE" }, dataDir: dir }), /storage class/);
    await assert.rejects(createStore({ env: { VAULT_STORE: "azure", VAULT_AZURE_CONTAINER: "c", VAULT_AZURE_TIER: "Archive", VAULT_AZURE_CONNECTION_STRING: "UseDevelopmentStorage=true" }, dataDir: dir }), /access tier/);
    // HTTPS only; plain http is accepted only for an emulator on this machine.
    await assert.rejects(createStore({ env: { VAULT_STORE: "s3", VAULT_S3_BUCKET: "b", VAULT_S3_ENDPOINT: "http://s3.example.com" }, dataDir: dir }), /https/);
    await assert.rejects(createStore({ env: { VAULT_STORE: "azure", VAULT_AZURE_CONTAINER: "c", VAULT_AZURE_CONNECTION_STRING: "DefaultEndpointsProtocol=http;AccountName=acct;AccountKey=AAAA;EndpointSuffix=core.windows.net" }, dataDir: dir }), /https/);
    assert.ok(await createStore({ env: { VAULT_STORE: "s3", VAULT_S3_BUCKET: "b", VAULT_S3_REGION: "us-east-1", VAULT_S3_ENDPOINT: "https://s3.us-east-1.amazonaws.com" }, dataDir: dir }));
    assert.ok(await createStore({ env: { VAULT_STORE: "azure", VAULT_AZURE_CONTAINER: "c", VAULT_AZURE_CONNECTION_STRING: "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=AAAA;EndpointSuffix=core.windows.net" }, dataDir: dir }));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

// Against the emulator that `npm run test:s3` or `npm run test:azure` started.
const live = ["s3", "azure"].includes(process.env.VAULT_STORE);
test("the configured cloud backend keeps one data object per file on the configured tier", { skip: !live && "runs under npm run test:s3 / test:azure" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "tip-vault-live-"));
  try {
    const store = await createStore({ env: { ...process.env, VAULT_S3_PART_BYTES: String(5 << 20), VAULT_AZURE_BLOCK_BYTES: String(4 << 20) }, dataDir: dir, quiet: true });
    await store.init();
    const big = [randomBytes(4 * 1024 * 1024 + 16), randomBytes(4 * 1024 * 1024 + 16), randomBytes(3 * 1024 * 1024)];
    await store.putMeta(ID, meta());
    for (let i = 0; i < big.length; i++) await store.putSegment(ID, i, big[i]);
    await store.putTable(ID, randomBytes(96));
    await store.putMeta(ID, meta({ state: "stored" }));
    const keys = []; for await (const k of store._backend.list("")) keys.push(k);
    assert.deepEqual(keys.sort(), [`aux/${ID}`, `data/${ID}`, `meta/${ID}.json`]);
    for (let i = 0; i < big.length; i++) assert.deepEqual(await store.getSegment(ID, i), big[i]);
    const all = Buffer.concat(big);
    assert.deepEqual(await store.readRange(ID, 4 * 1024 * 1024, 4 * 1024 * 1024 + 65536), new Uint8Array(all.subarray(4 * 1024 * 1024, 4 * 1024 * 1024 + 65536)));
    if (store.backend === "azure") {
      const cc = store._backend.containerClient; let name;
      for await (const b of cc.listBlobsFlat()) if (b.name.endsWith(`/data/${ID}`) && b.name.includes(dir.split("/").pop())) name = b.name;
      const bb = cc.getBlockBlobClient(name);
      assert.equal((await bb.getProperties()).accessTier, process.env.VAULT_AZURE_TIER ?? "Cool");
      assert.equal((await bb.getBlockList("committed")).committedBlocks.length, 3, "11 MiB in 4 MiB blocks: one blob, three blocks");
    }
    await store.deleteObjectData(ID);
    const left = []; for await (const k of store._backend.list("")) left.push(k);
    assert.deepEqual(left, []);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
