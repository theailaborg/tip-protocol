// Second independent security review (2026-12-13): one test per proven attack. Each test
// performs the attack against the real services and checks that it now fails.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { createDirectory } from "../directory/directory.js";
import { createDirectoryClient } from "../lib/directory-client.js";
import { wrapSealKeysForAudit, createClient } from "../lib/client.js";
import * as K from "../lib/keys.js";
import { kem, sig } from "../lib/pq.js";
import { checkpoint as CKPT, witnessSig as WIT, tombstone as TOMB, change as CHANGE } from "../lib/signed.js";
import { sequence } from "../lib/history.js";
import { randomBytes, b64, te, canon } from "../lib/util.js";

const book = identityBook();
let lookups = 0;
const counting = Object.assign(async (t) => { lookups++; return book.resolver(t); }, { at: async (t, ts) => { lookups++; return book.resolver.at(t, ts); } });
const auditSig = sig.keygen(), auditKem = kem.keygen();
const LAYOUT = [
  { region: "us-e", domain: "lab-a", org: "lab", account: "acct-a", backup: { region: "us-w2", account: "acct-bk", lock_days: 30, restore_tested: new Date().toISOString() } }, { region: "us-w", domain: "lab-b", org: "lab" },
  { region: "in", domain: "lab-a", org: "lab" }, { region: "eu", domain: "p-eu", org: "p-eu" },
];
const net = await startPlaces(4, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain, identity: counting }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, ...LAYOUT[i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-attack2-"));
const coord = await createCoordinator({ dataDir: coordDir, copies: 3, copiesCap: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, placeTimeoutMs: 5000 });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const rd = (buf) => (a, b) => buf.subarray(a, b);
const ana = await person(book, "tip://id/US-a800000000000001");
const ben = await person(book, "tip://id/US-b800000000000002");
const placeOf = (id) => net.places.find((p) => p.id === id);
async function store(data, { want = 3 } = {}) {
  const up = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
  const r = await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
  return { up, r };
}

test("R2-C1: a place cannot re-sign a copy of the account record with its own key", async () => {
  const thief = sig.keygen(), thiefKem = kem.keygen();
  const forged = { ...structuredClone(ana.record), acct_pub: b64(thief.publicKey), kem_pub: b64(thiefKem.publicKey), epoch: 999 };
  K.signAccount(forged, thief.secretKey);
  assert.equal(K.verifyAccountRecord(forged), true, "it is self-consistent, so the signature alone cannot catch it");
  await assert.rejects(K.unlockAccount(forged, { recoveryRaw: ana.rc.raw }), /not made with your vault key/);
  await assert.rejects(K.unlockAccount(forged, { passkey: ana.passkey }), /not made with your vault key/);
  // The real record still opens, and the sharing key comes from the secret, not the record.
  const amk = await K.unlockAccount(ana.record, { recoveryRaw: ana.rc.raw });
  const swapped = { ...structuredClone(ana.record), kem_pub: b64(thiefKem.publicKey) };
  await assert.rejects(K.sessionKeys(swapped, amk), /does not match its secret/);
});

test("R2-H2: an expired device key cannot backdate a deletion or a change", async () => {
  const { up, r } = await store(randomBytes(50_000));
  const longAgo = Date.now() - 30 * 24 * 3600e3;
  const dev = sig.keygen();
  const oldCert = await K.certifyDevice({ tipId: ana.tipId, devicePub: dev.publicKey, identityPub: ana.id.publicKey, identitySk: ana.id.secretKey, now: longAgo });
  const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: up.object_id, owner: ana.tipId, at: longAgo + 1000 }, dev.secretKey);
  const P = placeOf(r.copies[1].place_id);
  await assert.rejects(svc.call(P, "DELETE", `/v1/vault/objects/${up.object_id}`, { tombstone: t, cert: oldCert }), /outside this file's life/);
  await assert.rejects(coord.applyTombstone(await coord.load(up.object_id), t, oldCert), /Tombstone refused/);
  const mt = await ana.client.meta(P, up.object_id);
  // A change dated long ago, signed with the old device key: the audit service wants changes
  // dated now, and a place given it with a real order refuses the expired certificate.
  const ch = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: mt.seq + 1, prev: mt.head, by: ana.tipId, at: longAgo + 1000, ops: [{ op: "delete-request" }] }, dev.secretKey);
  await assert.rejects(ana.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: ch }), /signed by the owner who sends it|dated now/);
  await assert.rejects(svc.call(P, "POST", `/v1/vault/objects/${up.object_id}/changes`, { entries: [{ change: ch, cert: oldCert, seq: await sequence(ch, auditSig.secretKey, Date.now()) }] }), /long after it was made/);
  // Even ordered at its own (old) time, it predates the file, so it is refused.
  await assert.rejects(svc.call(P, "POST", `/v1/vault/objects/${up.object_id}/changes`, { entries: [{ change: ch, cert: oldCert, seq: await sequence(ch, auditSig.secretKey, longAgo + 1000) }] }), /before the file was stored/);
  // A device's own deletion dated 6 days back is refused (review 2026-12-19, finding 1: a
  // backdated deletion could slip under the date the fresh check starts).
  const before = Date.now();
  const back = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: up.object_id, owner: ana.tipId, at: before - 6 * 24 * 3600e3 }, ana.dev.secretKey);
  await assert.rejects(ana.client.call(P, "DELETE", `/v1/vault/objects/${up.object_id}`, { tombstone: back }), /dated now/);
  // One dated now: the purge clock starts when the place receives it, a full delay.
  const fresh = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: up.object_id, owner: ana.tipId, at: Date.now() }, ana.dev.secretKey);
  const res = await ana.client.call(P, "DELETE", `/v1/vault/objects/${up.object_id}`, { tombstone: fresh });
  assert.ok(res.purge_after >= before + 6.9 * 24 * 3600e3, "purge is a full delay after the place got it");
});

test("R2-M3: a place that was down when a file was deleted gets the deletion later", async () => {
  const { up, r } = await store(randomBytes(40_000));
  const downId = r.copies[2].place_id; const cfgOf = placesCfg.find((p) => p.id === downId); const realUrl = cfgOf.url;
  cfgOf.url = "http://127.0.0.1:1";
  const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: up.object_id, owner: ana.tipId, at: Date.now() }, ana.dev.secretKey);
  await ana.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/delete`, { tombstone: t });
  assert.deepEqual((await coord.load(up.object_id)).tombstone_pending, [downId]);
  assert.equal((await placeOf(downId).gw.store.getMeta(up.object_id)).state, "stored");
  cfgOf.url = realUrl;
  await coord.auditAll();
  assert.equal((await placeOf(downId).gw.store.getMeta(up.object_id)).state, "deleted");
  assert.deepEqual((await coord.load(up.object_id)).tombstone_pending, []);
});

test("R2-M4: tiny files still count against the allowance", async () => {
  const small = await startPlaces(1, book, { cfg: () => ({ quotaBytes: 1 << 20, placeId: "place-0" }) });
  try {
    let stored = 0, refused = null;
    for (let i = 0; i < 20 && !refused; i++) {
      try { await ana.client.upload({ place: small.places[0], length: 25, readData: rd(randomBytes(25)), recipients: [ana.session.owner] }); stored++; } catch (e) { refused = e; }
    }
    assert.match(String(refused?.message), /allowance/);
    assert.ok(stored <= 10, `only about 10 tiny files fit in 1 MiB, stored ${stored}`);
  } finally { await small.stop(); }
});

test("R2-M5: a malformed TIP-ID never reaches the identity lookup", async () => {
  const P = net.places[0]; const before = lookups;
  const cert = { body: { t: "tip-vault-device-cert", v: 1, tip_id: "tip://id/" + "x".repeat(8000) }, sig: "" };
  for (let i = 0; i < 20; i++) {
    const r = await fetch(P.url + "/v1/vault/library", { headers: { "x-tip-vault-cert": b64(te.encode(canon(cert))) } });
    assert.equal(r.status, 401);
  }
  assert.equal(lookups, before);
  assert.equal((await fetch(P.url + "/v1/vault/account/%E0%A4%A")).status, 400);
});

test("R2-M6: a person a file is shared with cannot take its id at another place", async () => {
  const { up } = await store(randomBytes(30_000), { want: 1 });
  await ana.client.share({ coord: C, places: [net.places[0]], id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  const mt = await ben.client.meta(net.places[0], up.object_id);
  await assert.rejects(ben.client.call(net.places[3], "POST", "/v1/vault/objects", { object_id: up.object_id, header: mt.header, record: mt.record, slot: 0, n: mt.n, stored_len: mt.stored_len }), /files you own/);
});

test("R2-M7: junk sent to a place is refused and does not stop later real changes", async () => {
  const { up, r } = await store(randomBytes(30_000));
  const [A, B, Cp] = r.copies.map((c) => placeOf(c.place_id));
  const junk = { change: { body: { t: "tip-vault-change", v: 1, object_id: up.object_id, seq: 1, prev: "x", by: ana.tipId, at: 9e15, ops: [] }, sig: "AAAA" }, cert: ana.cert, seq: { body: {}, sig: "AAAA" } };
  await assert.rejects(svc.call(Cp, "POST", `/v1/vault/objects/${up.object_id}/changes`, { entries: [junk] }), /refused|signature|order/);
  await ana.client.share({ coord: C, places: [A, B, Cp], id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  await ana.client.unshare({ coord: C, places: [A, B, Cp], id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId });
  for (const p of [A, B, Cp]) await assert.rejects(ben.client.meta(p, up.object_id), /No such file/);
});

test("R2-M8: the key log cannot re-date an old witnessed tree; versions must be sane", async () => {
  const logKey = sig.keygen(), w = sig.keygen();
  const old = Date.now() - 60 * 24 * 3600e3;
  const ck = CKPT.sign({ t: "tip-vault-checkpoint", v: 1, size: 3, root: b64(randomBytes(32)), at: Date.now() }, logKey.secretKey);
  const cos = WIT.sign({ t: "tip-vault-witness", v: 1, size: 3, root: ck.body.root, at: old }, w.secretKey);
  const c = createDirectoryClient({ url: "http://unused", logPub: logKey.publicKey, witnessPubs: [w.publicKey] });
  await assert.rejects(c.acceptCheckpoint({ checkpoint: ck, cosigs: [cos] }), /fresh witness/);
  const dir = await mkdtemp(join(tmpdir(), "tip-vault-dir3-"));
  const D = await createDirectory({ dataDir: dir, logSk: logKey.secretKey, identity: book.resolver, witnesses: [], quiet: true });
  try {
    for (const version of [1.5, 2 ** 40, 0]) {
      const e = await K.vaultKeyEntry({ tipId: ana.tipId, identityPub: ana.id.publicKey, identitySk: ana.id.secretKey, kemPub: ana.session.shareIdentity.pub, version: 1, now: Date.now() });
      e.body.version = version; // sent as raw JSON; a signer would refuse to sign it
      const res = await fetch(`http://127.0.0.1:${D.port}/v1/dir/keys`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ entry: e }) });
      assert.equal(res.status, 400, `version ${version}`);
    }
  } finally { await D.close(); await rm(dir, { recursive: true, force: true }); }
});
