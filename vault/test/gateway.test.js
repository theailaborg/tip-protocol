import test from "node:test";
import assert from "node:assert/strict";
import { identityBook, startPlaces, person, signInAgain } from "./helpers.js";
import { fetchAccount, createClient } from "../lib/client.js";
import * as K from "../lib/keys.js";
import * as F from "../lib/format.js";
import { randomBytes, equal, te } from "../lib/util.js";
import { signRequest } from "../lib/request.js";
import { sig } from "../lib/pq.js";

const book = identityBook();
const net = await startPlaces(1, book);
const P = net.places[0];
test.after(() => net.stop());

const ana = await person(book, "tip://id/US-a000000000000001");
const ben = await person(book, "tip://id/US-b000000000000002");
const rd = (buf) => (a, b) => buf.subarray(a, b);

test("health answers without sign-in", async () => {
  const r = await (await fetch(P.url + "/v1/vault/health")).json();
  assert.equal(r.ok, true); assert.equal(r.place_id, "place-0");
});

test("account record: owner stores it; anyone can read the encrypted record; nobody can overwrite another's", async () => {
  await ana.client.putAccount(P, ana.record);
  await ben.client.putAccount(P, ben.record);
  const rec = await fetchAccount(P.url, ana.tipId);
  assert.equal(rec.tip_id, ana.tipId);
  await assert.rejects(ben.client.putAccount(P, { ...ana.record }), /own account/);
});

test("upload and download a 2.3 MB file with record and thumbnail", async () => {
  const data = randomBytes(2_300_000);
  const up = await ana.client.upload({ place: P, slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], meta: { name: "Harbor sunrise.jpg", mime: "image/jpeg", size: data.length }, thumb: randomBytes(5000) });
  const got = await ana.client.download({ place: P, id: up.object_id, identity: ana.session.owner });
  assert.ok(equal(got.data, data));
  assert.equal(got.record.name, "Harbor sunrise.jpg");
  assert.equal(got.thumb.length, 5000);
});

test("sign-in rules: no certificate, wrong key, expired, replayed, other people's files", async () => {
  const r0 = await fetch(P.url + "/v1/vault/library");
  assert.equal(r0.status, 401);
  // certificate signed by a key that is not this TIP-ID's current key
  const fake = sig.keygen(); const dev = sig.keygen();
  const bad = await K.certifyDevice({ tipId: ana.tipId, devicePub: dev.publicKey, identityPub: fake.publicKey, identitySk: fake.secretKey, now: Date.now() });
  await assert.rejects(createClient({ tipId: ana.tipId, deviceSk: dev.secretKey, cert: bad }).library(P), /another key|refused/);
  // expired certificate
  const old = await signInAgain(book, ana, { now: Date.now() - 13 * 3600e3 });
  await assert.rejects(old.client.library(P), /expired/);
  // replayed request
  const h = await signRequest({ method: "GET", path: "/v1/vault/library", body: new Uint8Array(0), deviceSk: ana.dev.secretKey, cert: ana.cert, aud: P.id });
  assert.equal((await fetch(P.url + "/v1/vault/library", { headers: h })).status, 200);
  assert.equal((await fetch(P.url + "/v1/vault/library", { headers: h })).status, 401);
  // Ben cannot see Ana's file
  const lib = await ana.client.library(P);
  await assert.rejects(ben.client.meta(P, lib.objects[0].object_id), /No such file/);
});

test("the place refuses a wrong root, a wrong segment length and a forged receipt", async () => {
  const data = randomBytes(1_500_000);
  const { header, ctx, plan: p } = await F.createFile(data.length, [ana.session.owner], { owner: ana.tipId });
  const id = await F.objectId(header);
  await ana.client.call(P, "POST", "/v1/vault/objects", { object_id: id, header, record: await F.sealRecord(ctx, {}), slot: 0, n: p.n, stored_len: p.storedLen, places: [] });
  await assert.rejects(ana.client.call(P, "PUT", `/v1/vault/objects/${id}/segments/0`, randomBytes(10)), /wrong length/);
  for (let i = 0; i < p.n; i++) await ana.client.call(P, "PUT", `/v1/vault/objects/${id}/segments/${i}`, randomBytes(i < p.n - 1 ? p.seg + 16 : p.storedLen - (p.seg + 16) * (p.n - 1)));
  const { receipt } = await import("../lib/signed.js"); const { b64, sha256, canon } = await import("../lib/util.js");
  const rec = (await ana.client.meta(P, id)).record;
  const goodBody = { t: "tip-vault-receipt", v: 1, object_id: id, owner: ana.tipId, core_hash: b64(await F.coreHash(header)), suite: header.suite, stored_len: p.storedLen, n: p.n, unsealed_root: b64(randomBytes(32)), record_hash: b64(await sha256(canon(rec))), header_hash: (await ana.client.meta(P, id)).header_hash, created_at: Date.now() };
  await assert.rejects(ana.client.call(P, "POST", `/v1/vault/objects/${id}/complete`, { receipt: receipt.sign(goodBody, ana.dev.secretKey), place_root: b64(randomBytes(32)) }), /do not match the expected root/);
  await assert.rejects(ana.client.call(P, "POST", `/v1/vault/objects/${id}/complete`, { receipt: receipt.sign({ ...goodBody, stored_len: 5 }, ana.dev.secretKey), place_root: b64(randomBytes(32)) }), /receipt does not match/);
  await assert.rejects(ana.client.call(P, "POST", `/v1/vault/objects/${id}/complete`, { receipt: receipt.sign(goodBody, ben.dev.secretKey), place_root: b64(randomBytes(32)) }), /signature does not verify/);
  F.wipeContext(ctx);
});

test("share, open, adopt, then remove access", async () => {
  const data = randomBytes(900_000);
  const up = await ana.client.upload({ place: P, length: data.length, readData: rd(data), recipients: [ana.session.owner], meta: { name: "contract.pdf" } });
  await ana.client.share({ places: [P], id: up.object_id, owner: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  const got = await ben.client.download({ place: P, id: up.object_id, identity: ben.session.shareIdentity });
  assert.ok(equal(got.data, data));
  assert.equal((await ben.client.library(P)).shared_with_me.length, 1);
  // Ben adds his own symmetric lock beside his grant. The shared header does not change.
  const before = await ana.client.meta(P, up.object_id);
  const ad = await ben.client.adoptShare({ places: [P], id: up.object_id, shareIdentity: ben.session.shareIdentity, ownKey: ben.session.owner.key });
  assert.equal(ad.changed, true); assert.ok(ad.results.every((r) => r.ok));
  const mt = await ben.client.meta(P, up.object_id);
  assert.equal(mt.header_hash, before.header_hash);
  assert.ok(mt.grants[0].self_lock);
  assert.ok(equal((await ben.client.download({ place: P, id: up.object_id, identity: ben.session.owner })).data, data));
  // a viewer holding both identities opens whichever lock the current header has
  assert.ok(equal((await ben.client.download({ place: P, id: up.object_id, identity: [ben.session.owner, ben.session.shareIdentity] })).data, data));
  // Ben cannot change the shared header at all (security review H2)
  const ctx = await F.openHeader(mt.header, ben.session.shareIdentity);
  const evil = await F.rewriteStanzas(ctx, { removeKids: [ana.session.owner.kid] });
  const r = await ben.client.pushHeader([P], up.object_id, evil, { header: mt.header, header_counter: mt.header_counter });
  assert.equal(r[0].ok, false); assert.match(r[0].error, /Only the owner/);
  F.wipeContext(ctx);
  assert.ok(equal((await ana.client.download({ place: P, id: up.object_id, identity: ana.session.owner })).data, data));
  // Ana removes Ben
  await ana.client.unshare({ places: [P], id: up.object_id, owner: ana.session.owner, recipientTipId: ben.tipId });
  await assert.rejects(ben.client.meta(P, up.object_id), /No such file/);
  assert.ok(equal((await ana.client.download({ place: P, id: up.object_id, identity: ana.session.owner })).data, data));
});

test("delete: gone at once, purged after the delay, a legal hold stops the purge", async () => {
  const data = randomBytes(10_000);
  const a = await ana.client.upload({ place: P, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  const b = await ana.client.upload({ place: P, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  // legal hold on b (admin token configured below is absent, so set it through the store)
  const mb = await P.gw.store.getMeta(b.object_id); mb.legal_hold = true; await P.gw.store.putMeta(b.object_id, mb);
  for (const id of [a.object_id, b.object_id]) { const r = await ana.client.remove({ places: [P], id }); assert.ok(r[0].ok); }
  await assert.rejects(ana.client.meta(P, a.object_id), /deleted/);
  for (const id of [a.object_id, b.object_id]) { const m = await P.gw.store.getMeta(id); m.purge_after = Date.now() - 1; await P.gw.store.putMeta(id, m); }
  await P.gw.sweep();
  assert.equal(await P.gw.store.getSegment(a.object_id, 0), null, "purged");
  assert.ok(await P.gw.store.getSegment(b.object_id, 0), "held");
  // a tombstone stops the same object from being uploaded again
  await assert.rejects(ana.client.call(P, "POST", "/v1/vault/objects", { object_id: a.object_id, header: a.header, record: a.record, slot: 0, n: a.n, stored_len: a.stored_len }), /deleted/);
});

test("brake on: uploads wait, downloads still work", async () => {
  const data = randomBytes(5000);
  const up = await ana.client.upload({ place: P, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  P.gw.brake._s.engaged = true;
  try {
    await assert.rejects(ana.client.upload({ place: P, length: 10, readData: rd(randomBytes(10)), recipients: [ana.session.owner] }), /busy/);
    assert.ok(equal((await ana.client.download({ place: P, id: up.object_id, identity: ana.session.owner })).data, data));
  } finally { P.gw.brake._s.engaged = false; }
});

test("lost every device and the TIP-ID key was replaced: the recovery code alone restores the files", async () => {
  const data = randomBytes(1_200_000);
  const up = await ana.client.upload({ place: P, length: data.length, readData: rd(data), recipients: [ana.session.owner], meta: { name: "family.mov" } });
  // TIP-ID recovery gives Ana a new identity key; the vault record is untouched
  const newId = book.rotate(ana.tipId);
  const rec = await fetchAccount(P.url, ana.tipId);
  const amk = await K.unlockAccount(rec, { recoveryRaw: await K.parseRecoveryCode(ana.rc.text) });
  const s = await K.sessionKeys(rec, amk);
  const again = await signInAgain(book, ana, { identity: newId });
  const got = await again.client.download({ place: P, id: up.object_id, identity: s.owner });
  assert.ok(equal(got.data, data)); assert.equal(got.record.name, "family.mov");
  // the old device certificate no longer works
  await assert.rejects(ana.client.library(P), /another key|refused/);
  ana.client = again.client; ana.dev = again.dev; ana.cert = again.cert;
});

test("library state: signed, counter only goes up", async () => {
  const s1 = await ana.client.signLibrary(P, 1);
  const s2 = await ana.client.signLibrary(P, 2);
  const lib = await ana.client.library(P);
  assert.equal(lib.library_state.state.body.counter, 2);
  await ana.client.call(P, "PUT", "/v1/vault/library", { state: s1 });
  assert.equal((await ana.client.library(P)).library_state.state.body.counter, 2);
});
