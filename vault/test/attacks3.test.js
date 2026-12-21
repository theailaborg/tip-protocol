// Third independent security review (2026-12-13), of the file history, co-owners and notices.
// One test per proven attack: each repeats the attack against the real services and checks it fails.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit, createClient, checkSharedFile } from "../lib/client.js";
import * as F from "../lib/format.js";
import { kem, sig } from "../lib/pq.js";
import { change as CHANGE, headerHash } from "../lib/signed.js";
import { apply as applyChange, initialState, MAX_LOG } from "../lib/state.js";
import { randomBytes, equal, b64 } from "../lib/util.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
let clockOffset = 0;
const LAYOUT = [
  { region: "us-e", domain: "lab-a", org: "lab", account: "a", backup: { region: "us-w2", account: "bk", lock_days: 30, restore_tested: new Date().toISOString() } },
  { region: "us-w", domain: "lab-b", org: "lab", account: "b" }, { region: "in", domain: "lab-a", org: "lab", account: "a" }, { region: "eu", domain: "p-eu", org: "p-eu", account: "eu" },
];
const net = await startPlaces(4, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, ...LAYOUT[i] }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-attack3-"));
const coord = await createCoordinator({ dataDir: coordDir, copies: 3, copiesCap: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, maxChangesPerDay: 120, now: () => Date.now() + clockOffset });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const rd = (buf) => (a, b) => buf.subarray(a, b);
const placeOf = (id) => net.places.find((p) => p.id === id);
const ana = await person(book, "tip://id/US-a500000000000001");
const ben = await person(book, "tip://id/US-b500000000000002");
const h1 = await person(book, "tip://id/US-c500000000000003");
const h2 = await person(book, "tip://id/US-d500000000000004");
const dan = await person(book, "tip://id/US-e500000000000005");
const mal = await person(book, "tip://id/US-f500000000000006");
const both = (p) => [p.session.owner, p.session.shareIdentity];
async function store(p, data, want = 3) {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner] });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, r, places: r.copies.map((c) => placeOf(c.place_id)), id: up.object_id };
}
const add = (by, f, who) => by.client.addOwner({ coord: C, places: f.places, id: f.id, identity: both(by), ownerTipId: who.tipId, ownerKemPub: who.session.shareIdentity.pub });
const status = (p, id) => p.client.status(C, id);

test("R3-1: removing the helper in between does not make a helper's helper independent", async () => {
  const f = await store(ana, randomBytes(20_000));
  await add(ana, f, ben); await add(ben, f, h1); await add(h1, f, h2);
  await ben.client.requestDelete({ coord: C, id: f.id });
  const reqSeq = (await status(ana, f.id)).file.deletion.seq;
  // The reviewer's attack: drop H1 and approve in one change.
  const ctx = await F.openHeader((await h2.client.meta(f.places[0], f.id)).header, h2.session.shareIdentity);
  const h = await F.rewriteStanzas(ctx, { removeKids: [h1.session.shareIdentity.kid] }); F.wipeContext(ctx);
  await assert.rejects(h2.client.propose({ coord: C, id: f.id, retries: 0, header: h, ops: [{ op: "remove-owner", to: h1.tipId }, { op: "header", header_hash: await headerHash(h) }, { op: "delete-approve", request_seq: reqSeq }] }), /on its own/);
  // In two steps: still refused, the introduction chain is kept forever.
  await h2.client.removeOwner({ coord: C, places: f.places, id: f.id, identity: both(h2), ownerTipId: h1.tipId });
  await assert.rejects(h2.client.approveDelete({ coord: C, id: f.id, requestSeq: reqSeq }), /brought the other in/);
  // And an owner added after the request cannot approve it.
  await add(ana, f, dan);
  await assert.rejects(dan.client.approveDelete({ coord: C, id: f.id, requestSeq: reqSeq }), /added after the request/);
  assert.equal((await status(ana, f.id)).file.deleted, false);
});

test("R3-2: a co-owner cannot swap another person's lock for one they cannot open", async () => {
  const data = randomBytes(20_000);
  const f = await store(ana, data);
  await add(ana, f, ben);
  await ana.client.share({ coord: C, places: f.places, id: f.id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  const ctx = await F.openHeader((await ben.client.meta(f.places[0], f.id)).header, ben.session.shareIdentity);
  const fakeDan = { ...(await F.kemRecipient(kem.keygen().publicKey)), kid: dan.session.shareIdentity.kid };
  const fakeAna = { type: "sym", key: randomBytes(32), kid: ana.session.owner.kid };
  const h = await F.rewriteStanzas(ctx, { removeKids: [ana.session.owner.kid, dan.session.shareIdentity.kid], add: [fakeAna, fakeDan] }); F.wipeContext(ctx);
  await assert.rejects(ben.client.propose({ coord: C, id: f.id, retries: 0, header: h, ops: [{ op: "header", header_hash: await headerHash(h) }] }), /lock cannot be changed/);
  for (const P of f.places) { assert.ok(equal((await ana.client.download({ place: P, id: f.id, identity: ana.session.owner })).data, data)); assert.ok(equal((await dan.client.download({ place: P, id: f.id, identity: dan.session.shareIdentity })).data, data)); }
});

test("R3-3: a long history goes in pages, so repair and catch-up keep working, and it counts as storage", async () => {
  const data = randomBytes(15_000);
  const f = await store(ana, data, 2);
  // 46 shares: every header grows, so the history passes 1.5 MiB.
  for (let i = 0; i < 46; i++) await ana.client.share({ coord: C, places: f.places, id: f.id, identity: ana.session.owner, recipientTipId: `tip://id/US-${(0xa0000000 + i).toString(16).padStart(16, "0")}`, recipientKemPub: kem.keygen().publicKey });
  const o = await coord.load(f.id);
  assert.ok(JSON.stringify(o.log).length > 1_500_000, "the history is large");
  const m0 = await f.places[0].gw.store.getMeta(f.id);
  assert.ok(f.places[0].gw.store.ownerObjects(ana.tipId).find((x) => x.id === f.id).bytes > JSON.stringify(m0.log).length, "the history counts toward the owner's storage");
  // Lose a copy: the new one receives the whole history page by page and holds the right header.
  await f.places[1].gw.store.deleteObjectData(f.id);
  await coord.auditAll();
  const after = await coord.load(f.id);
  const fresh = after.copies.find((c) => c.state === "healthy" && c.place_id !== f.places[0].id && c.place_id !== f.places[1].id);
  assert.ok(fresh, after.events.map((e) => e.what).join("; "));
  const mf = await placeOf(fresh.place_id).gw.store.getMeta(f.id);
  assert.equal(mf.file_state.seq, 46); assert.equal(mf.header_hash, after.state.header_hash);
  assert.ok(equal((await ana.client.download({ place: placeOf(fresh.place_id), id: f.id, identity: ana.session.owner })).data, data));
});

test("R3-4: a place cannot show a reader a file it made itself under the creator's id", async () => {
  const f = await store(ana, randomBytes(12_000), 1);
  await ana.client.share({ coord: C, places: f.places, id: f.id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  // The place operator makes its own file for Dan and serves it under Ana's id.
  const fake = await F.createFile(64, [await F.kemRecipient(dan.session.shareIdentity.pub)], { owner: ana.tipId });
  const P = f.places[0]; const m = await P.gw.store.getMeta(f.id);
  m.header = fake.header; m.header_hash = await headerHash(fake.header); m.record = await F.sealRecord(fake.ctx, { name: "deed.pdf" });
  await P.gw.store.putMeta(f.id, m); F.wipeContext(fake.ctx);
  const keyOf = async (t) => book.keys.get(t).publicKey;
  assert.equal(await checkSharedFile(await dan.client.meta(P, f.id), keyOf, dan.tipId, auditSig.publicKey), false);
  await assert.rejects(dan.client.record(P, f.id, dan.session.shareIdentity), /not the file it claims/);
  await assert.rejects(dan.client.download({ place: P, id: f.id, identity: dan.session.shareIdentity }), /not the file it claims/);
});

test("R3-4b: a place cannot serve an older header the history has moved past", async () => {
  const f = await store(ana, randomBytes(9_000), 1);
  await ana.client.share({ coord: C, places: f.places, id: f.id, identity: ana.session.owner, recipientTipId: dan.tipId, recipientKemPub: dan.session.shareIdentity.pub });
  const P = f.places[0]; const old = (await P.gw.store.getMeta(f.id)).header;
  await ana.client.share({ coord: C, places: f.places, id: f.id, identity: ana.session.owner, recipientTipId: h1.tipId, recipientKemPub: h1.session.shareIdentity.pub });
  const keyOf = async (t) => book.keys.get(t).publicKey;
  assert.equal(await checkSharedFile(await dan.client.meta(P, f.id), keyOf, dan.tipId, auditSig.publicKey), true);
  const m = await P.gw.store.getMeta(f.id); m.header = old; m.header_hash = await headerHash(old); await P.gw.store.putMeta(f.id, m);
  assert.equal(await checkSharedFile(await dan.client.meta(P, f.id), keyOf, dan.tipId, auditSig.publicKey), false);
});

test("R3-5: a full history still lets owners remove people; one owner cannot flood it; CTIDs can be unlinked", async () => {
  // History rules: past the cap, only removal changes are taken.
  const st0 = await initialState({ objectId: "obj12345", creator: ana.tipId, header: { stanzas: [] } });
  const full = { ...st0, seq: MAX_LOG, owners: { ...st0.owners, [ben.tipId]: { added_by: ana.tipId, kind: "person", at: 1 } } };
  const mk = (ops, by = ana) => CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: "obj12345", seq: MAX_LOG + 1, prev: full.head, by: by.tipId, at: Date.now(), ops }, by.dev.secretKey);
  await assert.rejects(applyChange(full, { change: mk([{ op: "delete-cancel" }], ben) }, null, { headers: false }), /too many changes/);
  const r = await applyChange(full, { change: mk([{ op: "remove-owner", to: ben.tipId }]) }, null, { headers: false });
  assert.equal(r.state.owners[ben.tipId], undefined);
  // The audit service caps changes per signer per day (120 here); removals are exempt.
  const f = await store(ana, randomBytes(9_000), 1);
  await add(ana, f, ben);
  let refused = null;
  for (let i = 0; i < 130 && !refused; i++) { try { await ben.client.propose({ coord: C, id: f.id, ops: [{ op: i % 2 ? "delete-cancel" : "delete-request" }] }); } catch (e) { refused = e; } }
  assert.match(String(refused?.message), /Too many changes/);
  await ana.client.removeOwner({ coord: C, places: f.places, id: f.id, identity: ana.session.owner, ownerTipId: ben.tipId });
  // CTIDs: a junk link can be removed.
  await ana.client.linkCtid({ coord: C, id: f.id, ctid: "tip://c/OH-0000000000000-junk", mediaId: "e".repeat(64) });
  await ana.client.unlinkCtid({ coord: C, id: f.id, ctid: "tip://c/OH-0000000000000-junk" });
  assert.deepEqual((await status(ana, f.id)).file.ctids, []);
});

test("R3-6: repeated shares make one notice; one sender cannot push out other notices; unknown TIP-IDs get none", async () => {
  const a = await store(ana, randomBytes(5_000), 1);
  await ana.client.share({ coord: C, places: a.places, id: a.id, identity: ana.session.owner, recipientTipId: h2.tipId, recipientKemPub: h2.session.shareIdentity.pub });
  const m = await store(mal, randomBytes(5_000), 1);
  for (let i = 0; i < 6; i++) {
    await mal.client.share({ coord: C, places: m.places, id: m.id, identity: mal.session.owner, recipientTipId: h2.tipId, recipientKemPub: h2.session.shareIdentity.pub });
    await mal.client.unshare({ coord: C, places: m.places, id: m.id, identity: mal.session.owner, recipientTipId: h2.tipId });
  }
  assert.equal((await coord.notices(h2.tipId)).filter((n) => n.object_id === m.id).length, 1, "one notice for repeated shares of one file");
  for (let i = 0; i < 24; i++) { const x = await store(mal, randomBytes(2_000), 1); await mal.client.share({ coord: C, places: x.places, id: x.id, identity: mal.session.owner, recipientTipId: h2.tipId, recipientKemPub: h2.session.shareIdentity.pub }); }
  const list = await coord.notices(h2.tipId);
  assert.ok(list.filter((n) => n.by === mal.tipId).length <= 20);
  assert.ok(list.some((n) => n.by === ana.tipId && n.object_id === a.id), "Ana's notice is still there");
  const before = coord.repo.db.prepare("SELECT COUNT(*) AS n FROM person_docs WHERE kind = 'notices-h'").get().n;
  await mal.client.share({ coord: C, places: m.places, id: m.id, identity: mal.session.owner, recipientTipId: "tip://id/US-0000000000000bad", recipientKemPub: kem.keygen().publicKey });
  assert.equal(coord.repo.db.prepare("SELECT COUNT(*) AS n FROM person_docs WHERE kind = 'notices-h'").get().n, before, "no notices kept for a TIP-ID that does not exist");
});

// R3-7: one place is the owner's choice. When
// that place's backup stops qualifying, the file stays in the one place the owner chose and its
// status stops saying it has a locked backup. (The operations switch, which brings a file the
// owner left at two copies down to one, still restores the second copy: test/copies.test.js.)
test("R3-7: when a place's backup stops qualifying, a one-place file the owner chose stays in one place and says so", async () => {
  const f = await store(ana, randomBytes(8_000), 1);
  assert.equal(f.r.copies.length, 1);
  assert.equal(coord.summary(await coord.load(f.id)).copy_state.text, "Kept in 1 place with a locked backup");
  clockOffset = 100 * 86400e3;
  try {
    await coord.auditAll();
    const o = await coord.load(f.id);
    assert.equal(o.want, 1); assert.equal(o.copies.filter((c) => c.state === "healthy").length, 1, o.events.map((e) => e.what).join("; "));
    const st = coord.summary(o).copy_state;
    assert.equal(st.text, "Kept in 1 place"); assert.equal(st.backup_locked, false);
  } finally { clockOffset = 0; }
});
