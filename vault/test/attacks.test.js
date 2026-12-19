// One test per attack the independent security review proved on 2026-12-13. Each test
// performs the attack against the real services and checks that it now fails.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person, signInAgain } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { createWitness } from "../directory/directory.js";
import { createDirectoryClient } from "../lib/directory-client.js";
import { wrapSealKeysForAudit, createClient, checkSharedFile } from "../lib/client.js";
import * as K from "../lib/keys.js";
import * as F from "../lib/format.js";
import { kem, sig } from "../lib/pq.js";
import { signRequest } from "../lib/request.js";
import { checkpoint as CKPT, witnessSig as WIT, tombstone as TOMB, change as CHANGE, headerHash } from "../lib/signed.js";
import { startHash } from "../lib/state.js";
import { sequence } from "../lib/history.js";
import { leafHash, mth, consistencyProof } from "../lib/translog.js";
import { randomBytes, equal, b64 } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
// place-0 keeps a separate backup that meets every rule, so a file may live there alone.
const BACKUP = { region: "us-w2", account: "acct-backup", lock_days: 30, restore_tested: new Date().toISOString() };
const LAYOUT = [
  { region: "us-e", domain: "lab-a", org: "lab", account: "acct-a", backup: BACKUP }, { region: "us-w", domain: "lab-b", org: "lab" },
  { region: "in", domain: "lab-a", org: "lab" }, { region: "eu", domain: "p-eu", org: "p-eu" }, { region: "za", domain: "p-za", org: "p-za" },
];
const net = await startPlaces(5, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain }) });
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-attack-"));
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, ...LAYOUT[i] }));
const coord = await createCoordinator({ dataDir: coordDir, copies: 3, copiesCap: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const rd = (buf) => (a, b) => buf.subarray(a, b);
const ana = await person(book, "tip://id/US-a900000000000001");
const ben = await person(book, "tip://id/US-b900000000000002");
const placeOf = (id) => net.places.find((p) => p.id === id);

async function store(p, data, { primary = 0, want = 3, keys } = {}) {
  const P = net.places[primary];
  const up = await p.client.upload({ place: P, slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], meta: { name: "x.bin" } });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: P.id, slot: 0 }, want, seal_keys: await wrapSealKeysForAudit(keys ?? up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, r };
}

test("C1: a second setup cannot replace a vault; only the same master key moves the record forward", async () => {
  const P = net.places[0];
  await ana.client.putAccount(P, ana.record);
  // A fresh setup for the same TIP-ID (new master key) is refused.
  const again = await K.createAccount(ana.tipId, { passkeys: [{ id: "pk-new", prf: randomBytes(32) }], recoveryRaw: (await K.newRecoveryCode()).raw });
  await assert.rejects(ana.client.putAccount(P, again.record), /already exists/);
  // An unsigned or altered record is refused.
  await assert.rejects(ana.client.putAccount(P, { ...ana.record, wraps: [] }), /not signed/);
  // The real owner adds a passkey: signed with the same account key, epoch goes up.
  const amk = await K.unlockAccount(ana.record, { recoveryRaw: ana.rc.raw });
  const newer = await K.addPasskey(structuredClone(ana.record), amk, { id: "pk-laptop", prf: randomBytes(32) });
  await ana.client.putAccount(P, newer);
  // Replaying the older record does not roll it back.
  assert.equal((await ana.client.putAccount(P, ana.record)).state, "already newer");
  const stored = await P.gw.store.getAccount(ana.tipId);
  assert.equal(stored.epoch, newer.epoch);
  // The old recovery code still opens the stored record.
  assert.ok(equal(await K.unlockAccount(stored, { recoveryRaw: ana.rc.raw }), amk));
  // The audit service cannot write account records at all.
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  await assert.rejects(svc.putAccount(P, newer), /own account/);
});

test("H2: a person a file is shared with cannot lock the owner out", async () => {
  const data = randomBytes(200_000);
  const { up, r } = await store(ana, data, { want: 1 });
  const P = placeOf(r.copies[0].place_id);
  await ana.client.share({ coord: C, places: [P], id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  const mt = await ben.client.meta(P, up.object_id);
  const ctx = await F.openHeader(mt.header, ben.session.shareIdentity);
  // Ben signs a change that strips Ana's lock. The audit service refuses it (he is no owner),
  // and the place refuses anything that does not come from the audit service.
  const evil = await F.rewriteStanzas(ctx, { removeKids: [ana.session.owner.kid] });
  const ch = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: mt.seq + 1, prev: mt.head, by: ben.tipId, at: Date.now(), ops: [{ op: "header", header_hash: await headerHash(evil) }] }, ben.dev.secretKey);
  await assert.rejects(ben.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: ch, header: evil }), /Unknown file|only an owner/);
  await assert.rejects(ben.client.call(P, "POST", `/v1/vault/objects/${up.object_id}/changes`, { entries: [{ change: ch, cert: ben.cert, header: evil }] }), /audit service/);
  // Even ordered by a key that is not the audit service's, the place refuses it.
  const fake = sig.keygen();
  const svcFake = createClient({ tipId: "service", deviceSk: fake.secretKey, cert: null, service: true });
  await assert.rejects(svcFake.call(P, "POST", `/v1/vault/objects/${up.object_id}/changes`, { entries: [{ change: ch, cert: ben.cert, header: evil, seq: await sequence(ch, fake.secretKey, Date.now()) }] }), /Service signature refused/);
  // A lock for someone else is refused too.
  const { selfLock } = await import("../lib/signed.js");
  const lock = selfLock.sign({ t: "tip-vault-self-lock", v: 1, object_id: up.object_id, to_tip_id: ana.tipId, stanza: await F.lockFor(ctx, ben.session.owner), at: Date.now() }, ben.dev.secretKey);
  await assert.rejects(ben.client.call(P, "POST", `/v1/vault/objects/${up.object_id}/self-lock`, { lock }), /do not have access/);
  F.wipeContext(ctx);
  assert.ok(equal((await ana.client.download({ place: P, id: up.object_id, identity: ana.session.owner })).data, data));
});

test("H3: nobody can register someone else's file, and wrong seal keys are caught before any copy", async () => {
  const data = randomBytes(150_000);
  const up = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  const junk = {}; for (let s = 0; s < 8; s++) junk[s] = b64(randomBytes(32));
  await assert.rejects(ben.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ben.tipId) }), /your own stored files/);
  await assert.rejects(ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, seal_keys: await wrapSealKeysForAudit(junk, auditKem.publicKey, up.object_id, ana.tipId) }), /do not match the owner's receipt/);
  // The real registration still works afterwards, with copies the owner can open.
  const r = await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 9, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
  assert.equal(r.want, 3, "copies are capped (review M13)");
  assert.equal(r.copies.length, 3);
  for (const c of r.copies) assert.ok(equal((await ana.client.download({ place: placeOf(c.place_id), id: up.object_id, identity: ana.session.owner })).data, data));
});

test("H4: a deletion made directly at some places reaches every copy and is never rebuilt", async () => {
  const data = randomBytes(120_000);
  const { up, r } = await store(ana, data);
  const [c0, c1, c2] = r.copies.map((c) => placeOf(c.place_id));
  const res = await ana.client.remove({ places: [c1, c2], id: up.object_id });
  assert.ok(res.every((x) => x.ok));
  await coord.auditAll();
  const o = await coord.load(up.object_id);
  assert.equal(o.tombstoned, true);
  assert.equal((await c0.gw.store.getMeta(up.object_id)).state, "deleted", "the copy that missed the deletion got it from the audit service");
  // Purge at two places, then audit again: nothing is rebuilt.
  await c1.gw.store.deleteObjectData(up.object_id); await c2.gw.store.deleteObjectData(up.object_id);
  await coord.auditAll(); await coord.fill(await coord.load(up.object_id));
  const after = await coord.load(up.object_id);
  assert.equal(after.copies.length, 3);
  for (const p of net.places) { const m = await p.gw.store.getMeta(up.object_id); assert.ok(!m || m.state === "deleted"); }
});

test("H5: strangers cannot plant deletions, so repair still fills every copy", async () => {
  const data = randomBytes(100_000);
  const up = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: up.object_id, owner: ana.tipId, at: Date.now() }, ben.dev.secretKey);
  for (const p of net.places.slice(1)) await assert.rejects(ben.client.call(p, "DELETE", `/v1/vault/objects/${up.object_id}`, { tombstone: t }), /No such file/);
  await assert.rejects(ben.client.call(net.places[0], "DELETE", `/v1/vault/objects/${up.object_id}`, { tombstone: t }), /No such file|signature|owner/);
  const r = await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
  assert.equal(r.copies.length, 3);
});

test("H7: after the owner changes TIP-ID key, older files still repair", async () => {
  const cara = await person(book, "tip://id/US-c900000000000003");
  const data = randomBytes(90_000);
  const { up, r } = await store(cara, data, { want: 2 });
  assert.equal(r.copies.length, 2);
  book.rotate(cara.tipId);
  // One copy is lost; repair must relay the owner's old signatures to a new place.
  await placeOf(r.copies[1].place_id).gw.store.deleteObjectData(up.object_id);
  await coord.auditAll();
  const o = await coord.load(up.object_id);
  const live = o.copies.filter((c) => c.state === "healthy");
  assert.equal(live.length, 2, o.events.map((e) => e.what).join("; "));
  const again = await signInAgain(book, cara);
  const fresh = live.find((c) => c.place_id !== r.copies[0].place_id);
  assert.ok(equal((await again.client.download({ place: placeOf(fresh.place_id), id: up.object_id, identity: cara.session.owner })).data, data));
});

test("M8: a removal reaches a place that was down when it was made", async () => {
  const data = randomBytes(80_000);
  const { up, r } = await store(ana, data);
  const places = r.copies.map((c) => placeOf(c.place_id));
  await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  await ben.client.adoptShare({ places, id: up.object_id, shareIdentity: ben.session.shareIdentity, ownKey: ben.session.owner.key });
  const down = placesCfg.find((p) => p.id === places[2].id); const realUrl = down.url; down.url = "http://127.0.0.1:1";
  await ana.client.unshare({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId });
  assert.ok((await ben.client.meta(places[2], up.object_id)).file, "the place that was down still shows the old state");
  down.url = realUrl;
  await coord.auditAll();
  for (const p of places) await assert.rejects(ben.client.meta(p, up.object_id), /No such file/);
});

async function tamperAndRepair(change) {
  const data = randomBytes(70_000);
  const { up, r } = await store(ana, data, { want: 1 });
  assert.equal(r.copies.length, 1); assert.equal(r.protected, "one-place-backed-up");
  await ana.client.share({ coord: C, places: [placeOf(r.copies[0].place_id)], id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  const src = placeOf(r.copies[0].place_id);
  const m = await src.gw.store.getMeta(up.object_id); await change(m, up); await src.gw.store.putMeta(up.object_id, m);
  const o = await coord.load(up.object_id); o.want = 2; await coord.save(o);
  await coord.fill(o);
  return Object.assign(await coord.load(up.object_id), { _data: data });
}

test("M9a: a bad place cannot pass a changed header or history to new copies", async () => {
  const evil = await F.kemRecipient(kem.keygen().publicKey);
  let realHash;
  const after = await tamperAndRepair(async (m) => {
    realHash = m.header_hash;
    m.header = { ...m.header, stanzas: [...m.header.stanzas, { t: "xwing", kid: evil.kid, kem: b64(randomBytes(1120)), iv: b64(randomBytes(12)), wk: b64(randomBytes(48)) }] };
    m.log = []; m.file_state.readers = {};
  });
  assert.equal(after.copies.length, 2, after.events.map((e) => e.what).join("; "));
  // The new copy holds the history the audit service put in order, not the bad place's.
  const fresh = placeOf(after.copies[1].place_id);
  const m2 = await fresh.gw.store.getMeta(after.object_id);
  assert.equal(m2.header_hash, realHash); assert.equal(m2.file_state.seq, 1); assert.ok(m2.file_state.readers[ben.tipId]);
  assert.ok(equal((await ben.client.download({ place: fresh, id: after.object_id, identity: ben.session.shareIdentity })).data, after._data));
});

test("M9b: a forged change in a relayed history is refused", async () => {
  const data = randomBytes(30_000);
  const { up, r } = await store(ana, data, { want: 1 });
  const src = placeOf(r.copies[0].place_id); const mt = await ana.client.meta(src, up.object_id);
  const hist = await createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true }).call(src, "GET", `/v1/vault/objects/${up.object_id}/history`);
  const mallory = sig.keygen();
  // A change claiming to be Ana's, signed by another key, even with a real audit-service order.
  const ch = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: 1, prev: await startHash(up.object_id), by: ana.tipId, at: Date.now(), ops: [{ op: "delete-request" }] }, mallory.secretKey);
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  const dst = net.places.find((p) => p.id !== src.id);
  await assert.rejects(svc.call(dst, "POST", "/v1/vault/objects", { object_id: up.object_id, header: mt.header, first_header: hist.first_header, log: [{ change: ch, cert: ana.cert, seq: await sequence(ch, auditSig.secretKey, Date.now()) }], receipt: mt.receipt, owner_cert: mt.owner_cert, record: mt.record, slot: 1, n: mt.n, stored_len: mt.stored_len }), /change signature does not verify/);
  // A real change from Ana, sent by the real audit service, but put in order by another key.
  const real = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: 1, prev: await startHash(up.object_id), by: ana.tipId, at: Date.now(), ops: [{ op: "delete-cancel" }] }, ana.dev.secretKey);
  await assert.rejects(svc.call(src, "POST", `/v1/vault/objects/${up.object_id}/changes`, { entries: [{ change: real, cert: ana.cert, seq: await sequence(real, mallory.secretKey, Date.now()) }] }), /not put in order by the audit service/);
});

test("L18: a request signed for one place cannot be replayed at another", async () => {
  const h = await signRequest({ method: "GET", path: "/v1/vault/library", body: new Uint8Array(0), deviceSk: ana.dev.secretKey, cert: ana.cert, aud: "place-0" });
  assert.equal((await fetch(net.places[1].url + "/v1/vault/library", { headers: h })).status, 401);
  assert.equal((await fetch(net.places[0].url + "/v1/vault/library", { headers: h })).status, 200);
});

test("M11: one witness counts once, and a witness never cosigns two forks at the same size", async () => {
  const logKey = sig.keygen(), w1 = sig.keygen(), w2 = sig.keygen();
  const leaves1 = [await leafHash("a")], A = [...leaves1, await leafHash("b")], B = [...leaves1, await leafHash("c")];
  const ck = (lv) => (async () => CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: lv.length, root: b64(await mth(lv)), at: Date.now() }, logKey.secretKey))();
  // Repeated signature from one witness does not meet a 2-witness rule.
  const c1 = await ck(leaves1); const s = WIT.sign({ t: "tip-vault-witness", v: 1, size: 1, root: c1.body.root, at: Date.now() }, w1.secretKey);
  const client = createDirectoryClient({ url: "http://unused", logPub: logKey.publicKey, witnessPubs: [w1.publicKey, w2.publicKey], minWitnesses: 2 });
  await assert.rejects(client.acceptCheckpoint({ checkpoint: c1, cosigs: [s, s, s] }), /witness/);
  // Two forks offered at once: the witness answers one at a time and refuses the second.
  const w = createWitness({ sk: w1.secretKey, logPub: logKey.publicKey });
  await w.cosign({ checkpoint: c1, getProof: async () => [] });
  const slow = (lv) => async (m) => { await new Promise((r) => setTimeout(r, 30)); return (await consistencyProof(lv, m)).map(b64); };
  const results = await Promise.allSettled([w.cosign({ checkpoint: await ck(A), getProof: slow(A) }), w.cosign({ checkpoint: await ck(B), getProof: slow(B) })]);
  assert.deepEqual(results.map((x) => x.status).sort(), ["fulfilled", "rejected"]);
});

test("L21: non-zero padding in an earlier segment of a large file is refused", () => {
  const seg = 16, L = 10; // data ends inside segment 0; padding runs on into segment 1
  F.checkPadding(1, new Uint8Array(16), L, seg);
  const bad = new Uint8Array(16); bad[3] = 1;
  assert.throws(() => F.checkPadding(1, bad, L, seg), /bad padding/);
});

test("M10: a file a place made itself cannot pass as shared by someone else", async () => {
  const data = randomBytes(30_000);
  const P = net.places[0];
  const up = await ana.client.upload({ place: P, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: P.id, slot: 0 }, want: 1, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
  await ana.client.share({ coord: C, places: [P], id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  const keyOf = async (t) => book.keys.get(t).publicKey;
  const real = await ben.client.meta(P, up.object_id);
  assert.equal(await checkSharedFile(real, keyOf, ben.tipId, auditSig.publicKey), true);
  assert.equal(await checkSharedFile(real, keyOf, ben.tipId, sig.keygen().publicKey), false, "an order not signed by the audit service fails");
  assert.ok(equal(await ben.client.thumb(P, up.object_id, ben.session.shareIdentity) ?? new Uint8Array(0), new Uint8Array(0)));
  // A place relabels a file Mallory stored as coming from Ana.
  const mallory = await person(book, "tip://id/US-d900000000000005");
  const fake = await mallory.client.upload({ place: P, length: data.length, readData: rd(data), recipients: [mallory.session.owner] });
  await mallory.client.call(C, "POST", "/v1/coord/objects", { object_id: fake.object_id, primary: { place_id: P.id, slot: 0 }, want: 1, seal_keys: await wrapSealKeysForAudit(fake.sealKeys, auditKem.publicKey, fake.object_id, mallory.tipId) });
  await mallory.client.share({ coord: C, places: [P], id: fake.object_id, identity: mallory.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  const forged = { ...(await ben.client.meta(P, fake.object_id)), owner: ana.tipId };
  assert.equal(await checkSharedFile(forged, keyOf, ben.tipId, auditSig.publicKey), false);
});
