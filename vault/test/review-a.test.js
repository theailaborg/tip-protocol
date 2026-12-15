// Regression tests for the outside cryptography review "A" (findings CR-A-1 to CR-A-9).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createClient, wrapSealKeysForAudit, unwrapSealKeysForAudit } from "../lib/client.js";
import * as F from "../lib/format.js";
import * as R from "../lib/request.js";
import { receipt as RECEIPT } from "../lib/signed.js";
import { kem, sig } from "../lib/pq.js";
import { XWing } from "@noble/post-quantum/hybrid.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { randomBytes, equal, b64, unb64, te, hex, unhex, hkdf, hmac, gcmSeal, canon } from "../lib/util.js";

const book = identityBook();
const net = await startPlaces(1, book);
const P = net.places[0];
test.after(() => net.stop());
const ana = await person(book, "tip://id/US-a000000000000001");
const bob = await person(book, "tip://id/US-b000000000000002");
const rd = (buf) => (a, b) => buf.subarray(a, b);
const keyOf = (tip, at) => book.resolver.at(tip, at);

// Ana stores a file and gives Bob open-only access in the header. Bob keeps the file key.
async function sharedFile(len) {
  const data = randomBytes(len);
  const bobR = await F.kemRecipient(bob.session.shareIdentity.pub);
  const up = await ana.client.upload({ place: P, slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner, bobR], meta: { name: "invoice.txt" } });
  return { data, up };
}
// Bob makes other bytes of the same length under the same file key, sealed for the place.
async function forgeSegments(up, L) {
  const mt = await ana.client.meta(P, up.object_id);
  const ctx = await F.openHeader(mt.header, bob.session.shareIdentity);
  const plan = F.plan(L);
  const forged = randomBytes(L);
  const sealer = await F.placeSealer(await F.placeKeyRaw(ctx, mt.slot));
  const stored = [];
  for (let i = 0; i < plan.n; i++) stored.push(await sealer(i, await F.sealSegment(ctx, i, plan.n, await F.bodySegment(plan, i, L, rd(forged)))));
  F.wipeContext(ctx);
  return { forged, stored, mt };
}
// A place Bob controls: serves Ana's genuine header, record and receipt, but swaps segments.
function evilPlace({ stored, only = null, editMeta = null }) {
  return async (url, init) => {
    const m = url.match(/\/segments\/(\d+)$/);
    if (m && (only == null || only.includes(+m[1]))) return new Response(stored[+m[1]], { status: 200 });
    const r = await fetch(url, init);
    if (editMeta && /\/v1\/vault\/objects\/[^/]+$/.test(url) && (init?.method ?? "GET") === "GET") return new Response(JSON.stringify(await editMeta(await r.json())), { status: 200 });
    return r;
  };
}
const anaVia = (fetchImpl) => createClient({ tipId: ana.tipId, deviceSk: ana.dev.secretKey, cert: ana.cert, fetchImpl, keyOf });

test("CR-A-1: a reader who kept the file key and controls one place cannot pass off other bytes", async () => {
  const { up } = await sharedFile(5000);
  const { stored } = await forgeSegments(up, 5000);
  await assert.rejects(anaVia(evilPlace({ stored })).download({ place: P, id: up.object_id, identity: ana.session.owner }), /receipt|does not match|segment/i);
});

test("CR-A-1: a receipt re-signed by someone else, or with a changed root, is refused (owner's own file too)", async () => {
  const { up } = await sharedFile(5000);
  const { stored } = await forgeSegments(up, 5000);
  // The place rewrites the receipt's roots; the creator's signature no longer covers them.
  const swapRoot = async (mt) => { mt.receipt = structuredClone(mt.receipt); mt.receipt.body.unsealed_root = b64(randomBytes(32)); if ("seg_table" in mt.receipt.body) mt.receipt.body.seg_table = b64(randomBytes(32)); return mt; };
  await assert.rejects(anaVia(evilPlace({ stored, editMeta: swapRoot })).download({ place: P, id: up.object_id, identity: ana.session.owner }), /receipt/i);
  // The place re-signs the receipt with another person's device and certificate.
  const resign = async (mt) => { const body = { ...mt.receipt.body, unsealed_root: b64(randomBytes(32)) }; mt.receipt = RECEIPT.sign(body, bob.dev.secretKey); mt.owner_cert = bob.cert; return mt; };
  await assert.rejects(anaVia(evilPlace({ stored, editMeta: resign })).download({ place: P, id: up.object_id, identity: ana.session.owner }), /receipt/i);
  await assert.rejects(anaVia(evilPlace({ stored: [], editMeta: resign })).record(P, up.object_id, ana.session.owner), /receipt/i);
});

test("CR-A-1: sizes the place reports must be the ones in the receipt", async () => {
  const { up } = await sharedFile(5000);
  const grow = async (mt) => ({ ...mt, stored_len: mt.stored_len + 16 });
  await assert.rejects(anaVia(evilPlace({ stored: [], only: [], editMeta: grow })).download({ place: P, id: up.object_id, identity: ana.session.owner }), /receipt/i);
});

test("CR-A-1 and CR-A-3: with a sink, no unverified byte is released", async () => {
  const { data, up } = await sharedFile(1_500_000); // two segments
  const { stored } = await forgeSegments(up, data.length);
  for (const only of [[0], [1]]) {
    const got = [];
    await assert.rejects(anaVia(evilPlace({ stored, only })).download({ place: P, id: up.object_id, identity: ana.session.owner, sink: async (c) => { got.push(c.slice()); } }));
    const seen = new Uint8Array(got.reduce((a, c) => a + c.length, 0)); let o = 0; for (const c of got) { seen.set(c, o); o += c.length; }
    assert.ok(equal(seen, data.subarray(0, seen.length)), `forged segment ${only} leaked bytes into the sink`);
    if (only[0] === 0) assert.equal(seen.length, 0);
  }
  // The genuine file still streams in full.
  const got = []; await anaVia(fetch).download({ place: P, id: up.object_id, identity: ana.session.owner, sink: async (c) => { got.push(c.slice()); } });
  assert.equal(got.reduce((a, c) => a + c.length, 0), data.length);
});

test("CR-A-1 (CR-B-3): a thumbnail swapped by a place that holds the file key is refused", async () => {
  const data = randomBytes(3000);
  const bobR = await F.kemRecipient(bob.session.shareIdentity.pub);
  const up = await ana.client.upload({ place: P, slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner, bobR], meta: { name: "a.jpg" }, thumb: te.encode("genuine thumbnail") });
  const mt = await ana.client.meta(P, up.object_id);
  const ctx = await F.openHeader(mt.header, bob.session.shareIdentity);
  const forgedThumb = await F.sealThumb(ctx, te.encode("forged thumbnail")); F.wipeContext(ctx);
  const evil = async (url, init) => (/\/thumb$/.test(url) ? new Response(forgedThumb, { status: 200 }) : fetch(url, init));
  await assert.rejects(anaVia(evil).download({ place: P, id: up.object_id, identity: ana.session.owner }), /thumbnail/i);
  await assert.rejects(anaVia(evil).thumb(P, up.object_id, ana.session.owner), /thumbnail/i);
  assert.equal(new TextDecoder().decode(await anaVia(fetch).thumb(P, up.object_id, ana.session.owner)), "genuine thumbnail");
});

test("CR-A-2: the sealed file record does not reveal the name's length", async () => {
  const { ctx } = await F.createFile(10, [await F.ownerRecipient(randomBytes(32))]);
  const a = await F.sealRecord(ctx, { name: "a" }), b = await F.sealRecord(ctx, { name: "x".repeat(300), mime: "image/jpeg", size: 123456 });
  assert.equal(unb64(a.ct).length, unb64(b.ct).length);
  assert.deepEqual(await F.openRecord(ctx, b), { name: "x".repeat(300), mime: "image/jpeg", size: 123456 });
  F.wipeContext(ctx);
});

test("CR-A-7: seal keys wrapped for the audit service are bound to one object and owner", async () => {
  const k = kem.keygen(); const keys = { 0: b64(randomBytes(32)) };
  const w = await wrapSealKeysForAudit(keys, k.publicKey, "object-A", "tip://id/US-a000000000000001");
  assert.deepEqual(await unwrapSealKeysForAudit(w, k.secretKey, "object-A", "tip://id/US-a000000000000001"), keys);
  await assert.rejects(unwrapSealKeysForAudit(w, k.secretKey, "object-B", "tip://id/US-a000000000000001"));
  await assert.rejects(unwrapSealKeysForAudit(w, k.secretKey, "object-A", "tip://id/US-b000000000000002"));
});

test("CR-A-8: a lock whose IV is not 12 bytes is refused", async () => {
  const ownerKey = randomBytes(32), me = await F.ownerRecipient(ownerKey);
  const { header, ctx } = await F.createFile(10, [me]);
  const h = structuredClone(header), st = h.stanzas[0], iv = randomBytes(16);
  const kek = await hkdf(ownerKey, unb64(h.salt), "tip-vault owner wrap v1|" + st.kid);
  Object.assign(st, { iv: b64(iv), wk: b64(await gcmSeal(kek, iv, ctx.fk, te.encode(st.kid))) });
  h.mac = b64(await hmac(await hkdf(ctx.fk, unb64(h.salt), "tip-vault header v1"), F.coreCanon(h) + "|" + canon(h.stanzas)));
  assert.throws(() => F.checkHeaderShape(h), /iv/i);
  await assert.rejects(F.openHeader(h, me), /iv/i);
  await assert.rejects(F.openHeader(header, me, { extra: [st] }), /iv/i);
  F.wipeContext(ctx);
});

test("CR-A-9: signed statements with duplicate keys or non-integer numbers are refused", async () => {
  const enc = (s) => b64(te.encode(s));
  assert.throws(() => R.parseCertHeader(enc('{"body":{"tip_id":"a"},"body":{"tip_id":"b"},"sig":"x"}')), /duplicate/i);
  assert.throws(() => R.parseCertHeader(enc('{"body":{"not_after":1.0},"sig":"x"}')), /integer/i);
  assert.throws(() => R.parseCertHeader(enc('{"body":{"not_after":1e3},"sig":"x"}')), /integer/i);
  assert.deepEqual(R.parseCertHeader(enc('{"body":{"n":-5,"s":"\\u00e9"},"sig":"x"}')), { body: { n: -5, s: "é" }, sig: "x" });
  // A place refuses a request body that two parsers could read two ways.
  const { header, ctx, plan } = await F.createFile(10, [ana.session.owner], { owner: ana.tipId });
  const body = { object_id: await F.objectId(header), header, record: await F.sealRecord(ctx, {}), slot: 0, n: plan.n, stored_len: plan.storedLen };
  F.wipeContext(ctx);
  const raw = (s) => te.encode(s);
  await assert.rejects(ana.client.call(P, "POST", "/v1/vault/objects", raw('{"slot":5,' + JSON.stringify(body).slice(1))), /JSON|duplicate/i);
  await assert.rejects(ana.client.call(P, "POST", "/v1/vault/objects", raw(JSON.stringify(body).replace('"slot":0', '"slot":0.0'))), /JSON|integer/i);
});

// ---------- CR-A-5: known-answer tests for the post-quantum primitives in use.
test("CR-A-5: X-Wing matches draft-connolly-cfrg-xwing-kem-11 test vectors", () => {
  const v = JSON.parse(readFileSync(new URL("./kat/xwing-draft11.json", import.meta.url)));
  assert.equal(v.vectors.length, 3);
  for (const x of v.vectors) {
    const k = XWing.keygen(unhex(x.seed));
    assert.equal(hex(k.secretKey), x.sk); assert.equal(hex(k.publicKey), x.pk);
    assert.equal(hex(kem.publicOf(unhex(x.sk))), x.pk);
    const e = XWing.encapsulate(unhex(x.pk), unhex(x.eseed));
    assert.equal(hex(e.cipherText), x.ct); assert.equal(hex(e.sharedSecret), x.ss);
    assert.equal(hex(kem.decapsulate(unhex(x.ct), unhex(x.sk))), x.ss);
  }
});

test("CR-A-5: ML-DSA-65 matches NIST ACVP key generation, signing and verification vectors", () => {
  const v = JSON.parse(readFileSync(new URL("./kat/mldsa65-acvp.json", import.meta.url)));
  const H = (s) => unhex(s.toLowerCase()), same = (a, s) => assert.equal(hex(a), s.toLowerCase());
  for (const t of v.keyGen.tests) { const k = sig.keygen(H(t.seed)); same(k.publicKey, t.pk); same(k.secretKey, t.sk); }
  for (const t of v.sigGen.tests) same(ml_dsa65.sign(H(t.message), H(t.sk), { context: H(t.context), extraEntropy: false }), t.signature);
  let pass = 0, fail = 0;
  for (const t of v.sigVer.tests) {
    let ok; try { ok = ml_dsa65.verify(H(t.signature), H(t.message), H(t.pk), { context: H(t.context) }); } catch { ok = false; }
    assert.equal(ok, t.testPassed, `tcId ${t.tcId}: ${t.reason}`); t.testPassed ? pass++ : fail++;
  }
  assert.ok(pass >= 1 && fail >= 1);
});
