// Regression tests for the outside protocol review "B" (findings CR-B-1 to CR-B-12), against
// the real services. Every server started here is closed in test.after.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person, signInAgain } from "./helpers.js";
import { createDirectory, createWitness } from "../directory/directory.js";
import { createDirectoryClient } from "../lib/directory-client.js";
import * as K from "../lib/keys.js";
import http from "node:http";
import { signRequest } from "../lib/request.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import * as S from "../lib/state.js";
import { kem, sig } from "../lib/pq.js";
import { change as CHANGE, headerHash } from "../lib/signed.js";
import { randomBytes, equal } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: ["a", "b"][i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-review-b-"));
const coord = await createCoordinator({ dataDir: coordDir, copies: 3, copiesCap: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, maxChangesPerDay: 20 });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
const cleanup = [async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); }];
test.after(async () => { for (const f of cleanup.reverse()) await f(); });

const rd = (b) => (x, y) => b.subarray(x, y);
const placeOf = (id) => net.places.find((p) => p.id === id);
const both = (p) => [p.session.owner, p.session.shareIdentity];
async function store(p, data, want = 1) {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], meta: { name: "deed.pdf" } });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, id: up.object_id, places: r.copies.map((c) => placeOf(c.place_id)) };
}
const add = (by, f, who) => by.client.addOwner({ coord: C, places: f.places, id: f.id, identity: both(by), ownerTipId: who.tipId, ownerKemPub: who.session.shareIdentity.pub });

const ana = await person(book, "tip://id/US-a910000000000001"); // creator
const ben = await person(book, "tip://id/US-b910000000000002"); // co-owner, taken over
const h1 = await person(book, "tip://id/US-c910000000000003");  // helper 1
const h2 = await person(book, "tip://id/US-d910000000000004");  // helper 2
const dan = await person(book, "tip://id/US-e910000000000005"); // reader
const eve = await person(book, "tip://id/US-f910000000000006"); // another co-owner Ana adds

test("CR-B-1: two helpers a taken-over co-owner added side by side cannot delete the creator's file", async () => {
  const f = await store(ana, randomBytes(5000), 2);
  await add(ana, f, ben);
  await add(ben, f, h1); await add(ben, f, h2);
  const rq = await h1.client.requestDelete({ coord: C, id: f.id });
  await assert.rejects(h2.client.approveDelete({ coord: C, id: f.id, requestSeq: rq.seq }), /brought/);
  assert.equal((await ana.client.status(C, f.id)).file.deleted, false);
  // Two owners the creator added herself are still independent.
  await add(ana, f, eve);
  await ben.client.cancelDelete({ coord: C, id: f.id });
  const rq2 = await ben.client.requestDelete({ coord: C, id: f.id });
  await eve.client.approveDelete({ coord: C, id: f.id, requestSeq: rq2.seq });
  assert.equal((await ana.client.status(C, f.id)).file.deleted, true);
});

test("CR-B-2: a header change that adds or removes no lock is refused and is never a removal", async () => {
  const f = await store(ana, randomBytes(5000), 1);
  await add(ana, f, ben);
  const mt = await ben.client.meta(f.places[0], f.id);
  await assert.rejects(ben.client.propose({ coord: C, id: f.id, ops: [{ op: "header", header_hash: await headerHash(mt.header) }], header: mt.header }), /add or remove a lock/);
  assert.equal(S.isRemovalOnly({ creator: ana.tipId }, { by: ben.tipId, ops: [{ op: "header", header_hash: "x" }] }), false);
  assert.equal(S.isRemovalOnly({ creator: ana.tipId }, { by: ben.tipId, ops: [{ op: "unshare", to: dan.tipId }, { op: "header", header_hash: "x" }] }), true);
  // Leaving a share: only a reader, only themselves, no header, exact fields.
  const st = { owners: { [ana.tipId]: {} }, readers: { [ben.tipId]: {} } };
  const body = (by, ops, extra = {}) => ({ t: "tip-vault-change", v: 1, object_id: "o", seq: 2, prev: "p", by, at: 1, ops, ...extra });
  assert.equal(S.isSelfLeave(st, body(ben.tipId, [{ op: "unshare", to: ben.tipId }])), true);
  assert.equal(S.isSelfLeave(st, body(ben.tipId, [{ op: "unshare", to: ben.tipId }, { op: "header", header_hash: "x" }])), false, "never a header: only owners rewrite it");
  assert.equal(S.isSelfLeave(st, body(ben.tipId, [{ op: "unshare", to: dan.tipId }])), false, "never someone else");
  assert.equal(S.isSelfLeave(st, body(ben.tipId, [{ op: "unshare", to: ben.tipId }, { op: "share", to: dan.tipId, kid: "xw:1" }])), false, "nothing more");
  assert.equal(S.isSelfLeave(st, body(dan.tipId, [{ op: "unshare", to: dan.tipId }])), false, "only someone it was shared with");
  assert.equal(S.isSelfLeave(st, body(ben.tipId, [{ op: "unshare", to: ben.tipId }], { as: ana.tipId })), false, "never acting for someone");
  assert.equal(S.isSelfLeave(st, body(ben.tipId, [{ op: "unshare", to: ben.tipId }], { junk: "x" })), false, "exact fields only");
  assert.equal(S.isSelfLeave(st, body(ben.tipId, [{ op: "unshare", to: ben.tipId, junk: "x".repeat(10) }])), false, "exact operation fields only");
});

test("CR-B-2: the end of the reserve is kept for the creator, so she can always remove an owner", async () => {
  const st0 = await S.initialState({ objectId: "objXXXXX", creator: ana.tipId, header: { stanzas: [] } });
  const owners = { ...st0.owners, [ben.tipId]: { added_by: ana.tipId, kind: "person", at: 1 }, [eve.tipId]: { added_by: ana.tipId, kind: "person", at: 1 } };
  const mk = (st, ops, by) => ({ change: CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: "objXXXXX", seq: st.seq + 1, prev: st.head, by: by.tipId, at: Date.now(), ops }, by.dev.secretKey) });
  const near = { ...st0, owners, seq: S.MAX_LOG + S.LOG_RESERVE - (S.CREATOR_RESERVE ?? 64) };
  await assert.rejects(S.apply(near, mk(near, [{ op: "remove-owner", to: eve.tipId }], ben), null, { headers: false }), /too many changes/);
  const r = await S.apply(near, mk(near, [{ op: "remove-owner", to: ben.tipId }], ana), null, { headers: false });
  assert.equal(r.state.seq, near.seq + 1);
});

test("CR-B-6: places and the audit service count history the same way; removals always reach a place; a lagging place is flagged", async () => {
  const data = randomBytes(4000);
  const f = await store(ana, data, 1); const P = f.places[0];
  await ana.client.share({ coord: C, places: [P], id: f.id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  await add(ana, f, ben);
  // One count: the audit service's total is the place's own measure of what it holds.
  assert.equal((await coord.load(f.id)).log_bytes, S.logBytes ? S.logBytes((await P.gw.store.getMeta(f.id)).log) : JSON.stringify((await P.gw.store.getMeta(f.id)).log).length);
  // The place's history is over its cap (a place that miscounted, or a big history).
  const mt = await P.gw.store.getMeta(f.id); mt.log[0].pad = "x".repeat((S.MAX_LOG_BYTES + S.LOG_RESERVE_BYTES)); await P.gw.store.putMeta(f.id, mt);
  // A removal still reaches it, and the removed reader is refused there at once.
  await ana.client.unshare({ coord: C, places: [P], id: f.id, identity: ana.session.owner, recipientTipId: dan.tipId });
  await assert.rejects(dan.client.download({ place: P, id: f.id, identity: dan.session.shareIdentity }), /No such file/);
  // A change the place cannot take leaves it flagged as behind.
  await ana.client.share({ coord: C, places: [P], id: f.id, identity: ana.session.owner, recipientTipId: h1.tipId, recipientKemPub: h1.session.shareIdentity.pub });
  const copy = (await ana.client.status(C, f.id)).copies[0];
  assert.ok(copy.lagging, "the lagging place is flagged");
  assert.ok(copy.seq < (await ana.client.status(C, f.id)).seq);
});

// ---------- key log (CR-B-4, CR-B-5, CR-B-8)
const logKey = sig.keygen(), wKey = sig.keygen(), w2Key = sig.keygen();
let clock = Date.now();
const witness = createWitness({ sk: wKey.secretKey, logPub: logKey.publicKey });
const dirDir = await mkdtemp(join(tmpdir(), "tip-vault-review-b-dir-"));
const D = await createDirectory({ dataDir: dirDir, logSk: logKey.secretKey, identity: book.resolver, witnesses: [witness], quiet: true, now: () => clock, maxKeysPerTip: 3 });
cleanup.push(async () => { await D.close(); await rm(dirDir, { recursive: true, force: true }); });
const dirUrl = `http://127.0.0.1:${D.port}`;
const post = async (entry) => (await fetch(dirUrl + "/v1/dir/keys", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry }) })).status;
const vic = await person(book, "tip://id/US-a810000000000001");

test("CR-B-4: a stolen device session cannot pin a vault key; the owner can always replace it and sees a warning", async () => {
  clock = Date.now();
  assert.equal(await post(await K.vaultKeyEntry({ tipId: vic.tipId, identityPub: vic.id.publicKey, deviceSk: vic.dev.secretKey, cert: vic.cert, kemPub: vic.session.shareIdentity.pub, version: 1, now: clock })), 200);
  const stolen = await signInAgain(book, vic); const evil = kem.keygen();
  const evilEntry = (v) => K.vaultKeyEntry({ tipId: vic.tipId, identityPub: vic.id.publicKey, deviceSk: stolen.dev.secretKey, cert: stolen.cert, kemPub: evil.publicKey, version: v, now: clock });
  assert.equal(await post(await evilEntry(2 ** 31)), 409, "a version far ahead is refused");
  assert.equal(await post(await evilEntry(2)), 200);
  assert.equal(await post(await evilEntry(3)), 200); // the cap for device entries (3) is now reached
  // The owner signs with the TIP-ID key itself: taken even at the cap, and it is the current key.
  assert.equal(await post(await K.vaultKeyEntry({ tipId: vic.tipId, identityPub: vic.id.publicKey, identitySk: vic.id.secretKey, kemPub: vic.session.shareIdentity.pub, version: 4, now: clock })), 200);
  const c = createDirectoryClient({ url: dirUrl, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey], now: () => clock });
  const k = await c.vaultKeyOf(vic.tipId, vic.id.publicKey, { mine: vic.session.shareIdentity.pub });
  assert.ok(equal(k.kemPub, vic.session.shareIdentity.pub));
  assert.equal(k.signed_by, "identity"); assert.equal(k.current_is_mine, true);
  assert.equal(k.warning, true); assert.deepEqual(k.foreign.map((x) => x.version), [2, 3]);
});

test("CR-B-5: a client pinned before the log trimmed its checkpoints can still move forward", async () => {
  const c = createDirectoryClient({ url: dirUrl, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey], now: () => clock });
  await c.acceptCheckpoint(await D.latest());
  for (let i = 0; i < 1001; i++) await D.append({ kind: "library", state: { body: { owner: "tip://id/US-ff00000000000000", counter: i } } });
  clock += 7 * 3600e3; // the log re-signs and keeps only its last 1000 checkpoints
  const pin = await c.acceptCheckpoint(await D.fresh());
  assert.equal(pin.size, (await D.latest()).checkpoint.body.size);
});

test("CR-B-8: by default a checkpoint needs a majority of the configured witnesses", async () => {
  const cp = await D.fresh();
  const one = createDirectoryClient({ url: dirUrl, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey, w2Key.publicKey], now: () => clock });
  await assert.rejects(one.acceptCheckpoint(cp), /witness/);
  const solo = createDirectoryClient({ url: dirUrl, logPub: logKey.publicKey, witnessPubs: [wKey.publicKey], now: () => clock });
  await solo.acceptCheckpoint(cp);
});

// ---------- requests (CR-B-9, CR-B-11)
test("CR-B-9: a place checks the signature before reading a body, and sets server timeouts", async () => {
  const P = net.places[0];
  const h = await signRequest({ method: "PUT", path: "/v1/vault/library", body: new Uint8Array(0), deviceSk: ana.dev.secretKey, cert: ana.cert, aud: P.id });
  h["x-tip-vault-sig"] = h["x-tip-vault-sig"].slice(0, -4) + "AAAA"; // a forged signature
  const { port } = new URL(P.url);
  const status = await new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method: "PUT", path: "/v1/vault/library", headers: { ...h, "content-length": 2_000_000 } }, (res) => { res.resume(); resolve(res.statusCode); req.destroy(); });
    req.on("error", () => {});
    req.write(new Uint8Array(1024)); // the rest of the body never comes
    setTimeout(() => { req.destroy(); reject(new Error("the place waited for the body before checking the signature")); }, 3000);
  });
  assert.equal(status, 401);
  assert.ok(P.gw.server.headersTimeout <= 15000 && P.gw.server.requestTimeout > 0 && P.gw.server.requestTimeout <= 120000);
});

test("CR-B-11: a request signed before a service started is refused", async () => {
  const fresh = await startPlaces(1, book);
  cleanup.push(() => fresh.stop());
  const P = fresh.places[0];
  const h = await signRequest({ method: "GET", path: "/v1/vault/library", body: new Uint8Array(0), deviceSk: ana.dev.secretKey, cert: ana.cert, aud: P.id, now: Date.now() - 60_000 });
  const r = await fetch(P.url + "/v1/vault/library", { headers: h });
  assert.equal(r.status, 401);
  assert.match((await r.json()).error, /before this place started/);
  assert.equal((await fetch(P.url + "/v1/vault/library", { headers: await signRequest({ method: "GET", path: "/v1/vault/library", body: new Uint8Array(0), deviceSk: ana.dev.secretKey, cert: ana.cert, aud: P.id }) })).status, 200);
});

// ---------- history across places (CR-B-7), share caps (CR-B-10), account answers (CR-B-12)
test("CR-B-7: a client compares a file's history across places and the audit service, and spots a lagging or forked copy", async () => {
  const f = await store(ana, randomBytes(3000), 2);
  await ana.client.share({ coord: C, places: f.places, id: f.id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  await add(ana, f, eve);
  const ok = await ana.client.compareCopies({ places: f.places, id: f.id, coord: C });
  assert.equal(ok.consistent, true); assert.equal(ok.seq, 2);
  const Q = f.places[1]; const mt = await Q.gw.store.getMeta(f.id); const saved = structuredClone(mt);
  // One place is behind: it lacks the last change.
  mt.log.pop(); mt.file_state.seq = 1; mt.file_state.head = (await S.changeHash(mt.log[0].change)); await Q.gw.store.putMeta(f.id, mt);
  const lag = await ana.client.compareCopies({ places: f.places, id: f.id, coord: C });
  assert.equal(lag.consistent, false); assert.equal(lag.forked, false); assert.deepEqual(lag.behind, [Q.id]);
  // One place serves a head that is on no branch of the others' history.
  mt.file_state.head = "forked-head"; await Q.gw.store.putMeta(f.id, mt);
  const fork = await ana.client.compareCopies({ places: f.places, id: f.id, coord: C });
  assert.equal(fork.forked, true);
  await Q.gw.store.putMeta(f.id, saved);
});

test("CR-B-10: unsolicited shares are capped per recipient and per sender", async () => {
  const dir2 = await mkdtemp(join(tmpdir(), "tip-vault-review-b-c2-"));
  const c2 = await createCoordinator({ dataDir: dir2, copies: 3, copiesCap: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, maxSharesPerRecipientPerDay: 2, maxSharesPerSenderPerDay: 3 });
  cleanup.push(async () => { await c2.close(); await rm(dir2, { recursive: true, force: true }); });
  const C2 = { url: `http://127.0.0.1:${c2.port}`, aud: "audit" };
  const file = async () => { const data = randomBytes(2000); const up = await h2.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [h2.session.owner] }); await h2.client.call(C2, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 1, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, h2.tipId) }); return up.object_id; };
  const shareTo = async (id, who) => h2.client.share({ coord: C2, places: [net.places[0]], id, identity: h2.session.owner, recipientTipId: who.tipId, recipientKemPub: who.session.shareIdentity.pub });
  const ids = []; for (let i = 0; i < 4; i++) ids.push(await file());
  await shareTo(ids[0], dan); await shareTo(ids[1], dan);
  await assert.rejects(shareTo(ids[2], dan), /too many files today/);
  await shareTo(ids[2], eve);
  await assert.rejects(shareTo(ids[3], h1), /too many files today/);
});

test("CR-B-12: the open account answer holds only the record's own fields; unknown fields are refused", async () => {
  const P = net.places[0];
  await ana.client.putAccount(P, ana.record);
  await assert.rejects(ana.client.putAccount(P, { ...ana.record, note: "x" }), /unknown field/);
  const kept = await P.gw.store.getAccount(ana.tipId); await P.gw.store.putAccount(ana.tipId, { ...kept, operator_note: "internal", library_state: { x: 1 } });
  const r = await (await fetch(`${P.url}/v1/vault/account/${encodeURIComponent(ana.tipId)}`)).json();
  assert.deepEqual(Object.keys(r.record).sort(), Object.keys(ana.record).sort());
});
