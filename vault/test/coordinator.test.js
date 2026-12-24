import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readdir, readFile, writeFile, cp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { randomBytes, equal } from "../lib/util.js";
import { tombstone as TOMB, placeRoot as PLACE } from "../lib/signed.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
// Five places: The AI Lab on two clouds in three regions, plus two partner organizations.
const LAYOUT = [
  { region: "us-e", domain: "lab-cloud-a", org: "the-ai-lab" },
  { region: "us-w", domain: "lab-cloud-b", org: "the-ai-lab" },
  { region: "in", domain: "lab-cloud-a", org: "the-ai-lab" },
  { region: "eu", domain: "partner-eu", org: "partner-eu" },
  { region: "za", domain: "partner-za", org: "partner-za" },
];
const net = await startPlaces(5, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, region: LAYOUT[i].region, domain: LAYOUT[i].domain }) });
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-coord-"));
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, ...LAYOUT[i] }));
const coord = await createCoordinator({ dataDir: coordDir, copies: 3, copiesCap: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-a100000000000001");
const ben = await person(book, "tip://id/US-b100000000000002");
const rd = (buf) => (a, b) => buf.subarray(a, b);
const segDir = (placeIdx, id) => join(net.places[placeIdx].gw.store ? "" : "", "");

async function storeAndRegister(data, { residency = null, primary = 0, want = 3 } = {}) {
  const P = net.places[primary];
  const up = await ana.client.upload({ place: P, slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], meta: { name: "x.bin" } });
  const r = await ana.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: P.id, slot: 0 }, residency, want, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
  return { up, r };
}

test("register: three copies on three regions over two clouds, each restorable on its own, roots signed by the audit service", async () => {
  const data = randomBytes(2_600_000);
  const { up, r } = await storeAndRegister(data);
  assert.equal(r.copies.length, 3);
  assert.equal(new Set(r.copies.map((c) => c.region)).size, 3);
  assert.ok(new Set(r.copies.map((c) => c.domain)).size >= 2);
  assert.ok(r.copies.every((c) => PLACE.verify(c.signed_root, auditSig.publicKey)));
  for (const c of r.copies) {
    const P = net.places.find((p) => p.id === c.place_id);
    const got = await ana.client.download({ place: P, id: up.object_id, identity: ana.session.owner });
    assert.ok(equal(got.data, data), `restore from ${c.place_id} alone`);
  }
  assert.ok(["protected", "kept-3-places"].includes(r.protected));
});

test("audit: every copy passes when honest", async () => {
  const rep = await coord.auditAll();
  assert.ok(rep.length >= 3); assert.ok(rep.every((x) => x.state === "healthy"), JSON.stringify(rep));
});

test("a corrupted copy goes late, suspect, lost, then is rebuilt elsewhere", async () => {
  const data = randomBytes(3_100_000);
  const { up, r } = await storeAndRegister(data);
  const victim = r.copies.find((c) => c.place_id !== "place-0");
  const P = net.places.find((p) => p.id === victim.place_id);
  // Corrupt every segment of that copy (bit rot across the whole file).
  for (let i = 0; i < up.n; i++) { const s = await P.gw.store.getSegment(up.object_id, i); s[100] ^= 1; s[s.length - 50] ^= 1; await P.gw.store.putSegment(up.object_id, i, s); }
  const states = [];
  for (let k = 0; k < 3; k++) { await coord.auditAll(); states.push((await coord.load(up.object_id)).copies.find((c) => c.place_id === victim.place_id).state); }
  assert.deepEqual(states, ["late", "suspect", "lost"]);
  const o = await coord.load(up.object_id);
  const live = o.copies.filter((c) => c.state !== "lost");
  assert.equal(live.length, 3, "repaired back to three copies");
  const fresh = live.find((c) => !r.copies.some((x) => x.place_id === c.place_id));
  assert.ok(fresh, "a new place holds the rebuilt copy");
  const got = await ana.client.download({ place: net.places.find((p) => p.id === fresh.place_id), id: up.object_id, identity: ana.session.owner });
  assert.ok(equal(got.data, data));
});

test("a place that answers with another place's bytes fails the audit", async () => {
  const data = randomBytes(1_400_000);
  const { up, r } = await storeAndRegister(data);
  const [a, b] = r.copies;
  const PA = net.places.find((p) => p.id === a.place_id), PB = net.places.find((p) => p.id === b.place_id);
  // Place B throws its own copy away and serves place A's sealed bytes instead.
  for (let i = 0; i < up.n; i++) await PB.gw.store.putSegment(up.object_id, i, await PA.gw.store.getSegment(up.object_id, i));
  await PB.gw.store.putLeaves(up.object_id, await PA.gw.store.getLeaves(up.object_id));
  const o = await coord.load(up.object_id);
  const res = await coord.auditOne(o, o.copies.find((c) => c.place_id === b.place_id), "forward-test");
  assert.equal(res.ok, false);
});

test("a place that loses the file is replaced; residency limits where repairs go", async () => {
  const data = randomBytes(800_000);
  const { up, r } = await storeAndRegister(data, { residency: ["us-e", "us-w", "eu"] });
  assert.ok(r.copies.every((c) => ["us-e", "us-w", "eu"].includes(c.region)));
  const victim = r.copies.find((c) => c.place_id !== "place-0");
  await net.places.find((p) => p.id === victim.place_id).gw.store.deleteObjectData(up.object_id);
  await coord.auditAll();
  const o = await coord.load(up.object_id);
  assert.ok(o.events.some((e) => e.what.startsWith(`${victim.place_id} lost`)));
  const live = o.copies.filter((c) => c.state !== "lost");
  assert.ok(live.every((c) => ["us-e", "us-w", "eu"].includes(placesCfg.find((p) => p.id === c.place_id).region)), "repair stayed inside the chosen regions");
  assert.equal(live.length, 3, "the place that lost the file holds it again, as no other place is allowed");
  assert.equal(o.copies.length, 3, "the new copy replaced the lost one's record");
  assert.ok(o.copies.every((c) => c.state === "healthy"));
  const back = await ana.client.download({ place: net.places.find((p) => p.id === victim.place_id), id: up.object_id, identity: ana.session.owner });
  assert.ok(equal(back.data, data), "and it opens from there alone");
  assert.ok((await coord.auditAll()).filter((x) => x.object_id === up.object_id).every((x) => x.state === "healthy"));
});

test("a place that was off for days counts again once it is back, with the changes it missed", async () => {
  const data = randomBytes(500_000);
  const { up, r } = await storeAndRegister(data, { residency: ["us-e", "us-w", "eu"] });
  const victim = r.copies.find((c) => c.place_id !== "place-0"), pl = placesCfg.find((p) => p.id === victim.place_id), url = pl.url;
  pl.url = "http://127.0.0.1:9";
  try { for (let k = 0; k < 4; k++) await coord.auditAll(); } finally { pl.url = url; }
  let o = await coord.load(up.object_id);
  assert.equal(o.copies.find((c) => c.place_id === victim.place_id).state, "lost");
  assert.equal(o.events.filter((e) => /no other place can take a copy/.test(e.what)).length, 1, "said once, not on every pass");
  await coord.auditAll();
  o = await coord.load(up.object_id);
  assert.equal(o.copies.length, 3); assert.ok(o.copies.every((c) => c.state === "healthy"), JSON.stringify(o.copies));
  assert.ok(o.events.some((e) => /it has the file again/.test(e.what))); assert.ok(!o.events.some((e) => /^copied to/.test(e.what) && e.at > o.events.find((x) => /no other place/.test(x.what)).at), "nothing was copied twice");
});

test("a place that answers with wrong bytes is not given the file again", async () => {
  const data = randomBytes(500_000);
  const { up, r } = await storeAndRegister(data, { residency: ["us-e", "us-w", "eu"] });
  const victim = r.copies.find((c) => c.place_id !== "place-0"), P = net.places.find((p) => p.id === victim.place_id);
  for (let i = 0; i < up.n; i++) { const s = await P.gw.store.getSegment(up.object_id, i); for (let j = 0; j < s.length; j += 1000) s[j] ^= 1; await P.gw.store.putSegment(up.object_id, i, s); }
  for (let k = 0; k < 5; k++) await coord.auditAll();
  const o = await coord.load(up.object_id), c = o.copies.find((x) => x.place_id === victim.place_id);
  assert.equal(c.state, "lost"); assert.equal(o.copies.length, 3);
  assert.equal(o.events.filter((e) => /no other place can take a copy/.test(e.what)).length, 1);
});

test("a deletion beats repair: copies are deleted everywhere and never rebuilt", async () => {
  const data = randomBytes(600_000);
  const { up, r } = await storeAndRegister(data);
  const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: up.object_id, owner: ana.tipId, at: Date.now() }, ana.dev.secretKey);
  const res = await ana.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/delete`, { tombstone: t });
  assert.ok(res.results.every((x) => x.ok));
  // A place loses its (deleted) data; the audit must not bring it back.
  await net.places.find((p) => p.id === r.copies[1].place_id).gw.store.deleteObjectData(up.object_id);
  await coord.auditAll();
  const o = await coord.load(up.object_id);
  assert.equal(o.tombstoned, true);
  assert.equal(o.copies.length, 3, "no new copies after deletion");
  const after = o.events.slice(o.events.findIndex((e) => e.what === "tombstone received") + 1);
  assert.deepEqual(after, [], "the audit service never even tries to audit or repair a deleted file");
  for (const c of r.copies) { const m = await net.places.find((p) => p.id === c.place_id).gw.store.getMeta(up.object_id); assert.ok(!m || m.state === "deleted"); }
});

test("share through the history: every copy gets it; the reader adopts a lock, then loses access everywhere", async () => {
  const data = randomBytes(300_000);
  const { up, r } = await storeAndRegister(data);
  const places = r.copies.map((c) => net.places.find((p) => p.id === c.place_id));
  const res = await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  assert.equal(res.seq, 1);
  for (const P of places) assert.ok(equal((await ben.client.download({ place: P, id: up.object_id, identity: ben.session.shareIdentity })).data, data));
  assert.equal((await ben.client.library(places[2])).shared_with_me.length, 1);
  const before = await ana.client.meta(places[0], up.object_id);
  const ad = await ben.client.adoptShare({ places, id: up.object_id, shareIdentity: ben.session.shareIdentity, ownKey: ben.session.owner.key });
  assert.ok(ad.results.every((x) => x.ok));
  const mt = await ben.client.meta(places[1], up.object_id);
  assert.equal(mt.header_hash, before.header_hash, "an own lock never changes the shared header");
  assert.ok(mt.self_lock);
  assert.ok(equal((await ben.client.download({ place: places[1], id: up.object_id, identity: [ben.session.owner, ben.session.shareIdentity] })).data, data));
  // Ben is a reader: he cannot change the file in any way.
  await assert.rejects(ben.client.requestDelete({ coord: C, id: up.object_id }), /Unknown file|only an owner/);
  await ana.client.unshare({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId });
  for (const P of places) await assert.rejects(ben.client.meta(P, up.object_id), /No such file/);
  for (const P of places) { const m = await P.gw.store.getMeta(up.object_id); assert.equal(m.self_locks[ben.tipId], undefined); assert.ok(!m.header.stanzas.some((x) => x.kid === ben.session.shareIdentity.kid)); }
  assert.ok(equal((await ana.client.download({ place: places[2], id: up.object_id, identity: ana.session.owner })).data, data));
});

test("a person a file was shared with can take themselves off it, and nothing more", async () => {
  const data = randomBytes(120_000);
  const { up, r } = await storeAndRegister(data);
  const places = r.copies.map((c) => net.places.find((p) => p.id === c.place_id));
  await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
  assert.equal((await ben.client.library(places[0])).shared_with_me.filter((o) => o.object_id === up.object_id).length, 1);
  // Ben still cannot make any other change: no deletion, no removing someone else, no sharing on.
  await assert.rejects(ben.client.requestDelete({ coord: C, id: up.object_id }), /Unknown file|only an owner/);
  await assert.rejects(ben.client.unshare({ coord: C, places, id: up.object_id, identity: ben.session.shareIdentity, recipientTipId: ana.tipId }), /Unknown file|only an owner|no access/);
  // A reader can never rewrite the header, even on the way out: places cannot check its seal, so a
  // damaged one would lock every owner out (review 2026-12-17).
  const mt0 = await ben.client.meta(places[0], up.object_id);
  const { change: CH } = await import("../lib/signed.js");
  const badLeave = CH.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: mt0.seq + 1, prev: mt0.head, by: ben.tipId, at: Date.now(), ops: [{ op: "unshare", to: ben.tipId }, { op: "header", header_hash: mt0.header_hash }] }, ben.dev.secretKey);
  await assert.rejects(ben.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: badLeave, header: mt0.header }), /Unknown file|only an owner/);
  const padded = CH.sign({ t: "tip-vault-change", v: 1, object_id: up.object_id, seq: mt0.seq + 1, prev: mt0.head, by: ben.tipId, at: Date.now(), ops: [{ op: "unshare", to: ben.tipId }], junk: "x".repeat(5000) }, ben.dev.secretKey);
  await assert.rejects(ben.client.call(C, "POST", `/v1/coord/objects/${up.object_id}/changes`, { change: padded }), /Unknown file|only an owner/);
  // He takes himself off: the file leaves his list on every copy; his lock stays, marked departed.
  const res = await ben.client.leave({ coord: C, places, id: up.object_id });
  assert.equal(res.seq, 2);
  for (const P of places) await assert.rejects(ben.client.meta(P, up.object_id), /No such file/);
  for (const P of places) { const m = await P.gw.store.getMeta(up.object_id); assert.equal(m.file_state.readers[ben.tipId], undefined); assert.ok(Object.keys(m.file_state.departed ?? {}).length >= 1); }
  assert.equal((await ben.client.library(places[0])).shared_with_me.filter((o) => o.object_id === up.object_id).length, 0);
  // The owner keeps the file and can still change who has it; leaving twice is refused.
  assert.ok(equal((await ana.client.download({ place: places[1], id: up.object_id, identity: ana.session.owner })).data, data));
  // A file Ben took out cannot be sent to him again, by sharing or as an owner.
  await assert.rejects(ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub }), /took this file out/);
  await assert.rejects(ana.client.addOwner({ coord: C, places, id: up.object_id, identity: ana.session.owner, ownerTipId: ben.tipId, ownerKemPub: ben.session.shareIdentity.pub }), /took this file out/);
  // Ana's next header change drops Ben's departed lock, so departed locks never pile up.
  const cy = await person(book, "tip://id/US-c100000000000003");
  await ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: cy.tipId, recipientKemPub: cy.session.shareIdentity.pub });
  for (const P of places) { const m = await P.gw.store.getMeta(up.object_id); assert.equal(m.file_state.departed, undefined); assert.ok(!m.header.stanzas.some((x) => x.kid === ben.session.shareIdentity.kid)); assert.ok(m.header.stanzas.some((x) => x.kid === cy.session.shareIdentity.kid)); }
  assert.ok(equal((await cy.client.download({ place: places[0], id: up.object_id, identity: cy.session.shareIdentity })).data, data));
  assert.ok(equal((await ana.client.download({ place: places[2], id: up.object_id, identity: ana.session.owner })).data, data));
  await assert.rejects(ben.client.leave({ coord: C, places, id: up.object_id }), /No such file|Unknown file|no access|No place answered/);
  // Ana heard that Ben left; Ben's own "shared with you" notice for it is gone.
  assert.ok((await coord.notices(ana.tipId)).some((n) => n.kind === "share_left" && n.object_id === up.object_id && n.about === ben.tipId));
  assert.ok(!(await coord.notices(ben.tipId)).some((n) => n.kind === "shared_with_you" && n.object_id === up.object_id));
});

test("consent: a person decides who may put files in their vault, and the audit service enforces it", async () => {
  const data = randomBytes(60_000);
  const { up, r } = await storeAndRegister(data);
  const places = r.copies.map((c) => net.places.find((p) => p.id === c.place_id));
  const dee = await person(book, "tip://id/US-d100000000000004");
  const share = (to) => ana.client.share({ coord: C, places, id: up.object_id, identity: ana.session.owner, recipientTipId: to.tipId, recipientKemPub: to.session.shareIdentity.pub });
  assert.deepEqual(await dee.client.sharing(C), { nobody: false, blocked: [] });
  // Nobody: shares and ownerships are refused.
  assert.deepEqual(await dee.client.setSharing(C, { nobody: true }), { nobody: true, blocked: [] });
  await assert.rejects(share(dee), /does not take files from you/);
  await assert.rejects(ana.client.addOwner({ coord: C, places, id: up.object_id, identity: ana.session.owner, ownerTipId: dee.tipId, ownerKemPub: dee.session.shareIdentity.pub }), /does not take files from you/);
  // Anyone but Ana.
  await dee.client.setSharing(C, { nobody: false });
  assert.deepEqual(await dee.client.setSharing(C, { block: ana.tipId }), { nobody: false, blocked: [ana.tipId] });
  await assert.rejects(share(dee), /does not take files from you/);
  await assert.rejects(dee.client.setSharing(C, { block: dee.tipId }), /another TIP-ID/);
  await assert.rejects(dee.client.setSharing(C, { block: "javascript:x" }), /another TIP-ID/);
  // Only Dee can read or change Dee's choice.
  assert.deepEqual(await ana.client.sharing(C), { nobody: false, blocked: [] });
  await dee.client.setSharing(C, { unblock: ana.tipId });
  await share(dee);
  assert.equal((await dee.client.library(places[0])).shared_with_me.filter((o) => o.object_id === up.object_id).length, 1);
});

test("the creator always stays an owner, so nobody is left as the last owner of a file they never wanted (review 2026-12-17)", async () => {
  const data = randomBytes(40_000);
  const { up, r } = await storeAndRegister(data);
  const places = r.copies.map((c) => net.places.find((p) => p.id === c.place_id));
  const eve = await person(book, "tip://id/US-e100000000000005");
  await ana.client.addOwner({ coord: C, places, id: up.object_id, identity: ana.session.owner, ownerTipId: eve.tipId, ownerKemPub: eve.session.shareIdentity.pub });
  await assert.rejects(ana.client.removeOwner({ coord: C, places, id: up.object_id, identity: ana.session.owner, ownerTipId: ana.tipId }), /creator stays an owner/);
  // Eve can always say no: she takes herself off, and it is not sent to her again.
  await eve.client.removeOwner({ coord: C, places, id: up.object_id, identity: eve.session.shareIdentity, ownerTipId: eve.tipId });
  const st = await ana.client.status(C, up.object_id);
  assert.deepEqual(st.file.owners.map((o) => o.tip_id), [ana.tipId]);
  await assert.rejects(ana.client.addOwner({ coord: C, places, id: up.object_id, identity: ana.session.owner, ownerTipId: eve.tipId, ownerKemPub: eve.session.shareIdentity.pub }), /took this file out/);
});

test("operator switches: sharing and owners off at the audit service refuse them whatever the page does", async () => {
  const dir2 = await mkdtemp(join(tmpdir(), "tip-vault-coord-off-"));
  const c2 = await createCoordinator({ dataDir: dir2, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, allowShare: false, allowOwners: false });
  try {
    const C2 = { url: `http://127.0.0.1:${c2.port}`, aud: "audit" };
    const data = randomBytes(30_000); const P = net.places[0];
    const up = await ana.client.upload({ place: P, slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], meta: { name: "y.bin" } });
    const reg = await ana.client.call(C2, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: P.id, slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
    const places = reg.copies.map((c) => net.places.find((p) => p.id === c.place_id));
    await assert.rejects(ana.client.share({ coord: C2, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub }), /Sharing is switched off/);
    // Health says which switches are on, so a deploy can be checked from outside.
    assert.deepEqual((await (await fetch(C2.url + "/v1/coord/health")).json()).features, { consent: true, sharing: false, owners: false, trash: true, links: false, drops: false, comments: false, folder_editors: false, upload_ticket: false, max_copies: 2 });
    assert.deepEqual((await (await fetch(C.url + "/v1/coord/health")).json()).features, { consent: true, sharing: true, owners: true, trash: true, links: true, drops: true, comments: false, folder_editors: false, upload_ticket: false, max_copies: 3 });
    await assert.rejects(ana.client.addOwner({ coord: C2, places, id: up.object_id, identity: ana.session.owner, ownerTipId: ben.tipId, ownerKemPub: ben.session.shareIdentity.pub }), /Adding owners is switched off/);
  } finally { await c2.close(); await rm(dir2, { recursive: true, force: true }); }
});

test("a leave waits until every place that keeps the file accepts it, so an older place never stalls (review 2026-12-17)", async () => {
  const { PLACE_FEATURES } = await import("../server/gateway.js");
  const saved = [...PLACE_FEATURES]; PLACE_FEATURES.length = 0;
  const dir3 = await mkdtemp(join(tmpdir(), "tip-vault-coord-old-"));
  const c3 = await createCoordinator({ dataDir: dir3, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true });
  try {
    const C3 = { url: `http://127.0.0.1:${c3.port}`, aud: "audit" };
    const data = randomBytes(20_000); const P = net.places[1];
    const up = await ana.client.upload({ place: P, slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], meta: { name: "z.bin" } });
    const reg = await ana.client.call(C3, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: P.id, slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
    const places = reg.copies.map((c) => net.places.find((p) => p.id === c.place_id));
    await ana.client.share({ coord: C3, places, id: up.object_id, identity: ana.session.owner, recipientTipId: ben.tipId, recipientKemPub: ben.session.shareIdentity.pub });
    await assert.rejects(ben.client.leave({ coord: C3, places, id: up.object_id }), /not available on every storage place/);
    for (const Pl of places) assert.equal((await Pl.gw.store.getMeta(up.object_id)).file_state.seq, 1, "only the share; the leave was not sent");
  } finally { PLACE_FEATURES.push(...saved); await c3.close(); await rm(dir3, { recursive: true, force: true }); }
});

test("the owner sees copy states; another person cannot", async () => {
  const lib = (await ana.client.library(net.places[0])).objects;
  const id = lib.find((o) => !o.deleted).object_id;
  const s = await ana.client.call(C, "GET", `/v1/coord/objects/${id}`);
  assert.ok(s.copies.length >= 1);
  await assert.rejects(ben.client.call(C, "GET", `/v1/coord/objects/${id}`), /Unknown file/);
});
