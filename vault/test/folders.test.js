// Folders, logical files and versions (SPEC section 18), tried the way an attacker would try them.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { resourceChange as RCHANGE } from "../lib/signed.js";
import { randomBytes, b64 } from "../lib/util.js";
import { resStartHash } from "../lib/resources.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-folders-"));
const coord = await createCoordinator({ dataDir: coordDir, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, mirrorJson: false });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-f100000000000001");
const ben = await person(book, "tip://id/US-f200000000000002");
const owner = (p) => p.session.owner.key;
const rd = (b) => (x, y) => b.subarray(x, y);
async function stored(p, data = randomBytes(3000)) {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner] });
  await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return up.object_id;
}
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };

test("folders: names are sealed, the server never holds one; nested, renamed and moved", async () => {
  const work = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Work 2027" });
  const tax = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: work.id, name: "Tax returns" });
  const row = coord.repo.db.prepare("SELECT json FROM resources WHERE id = ?").get(tax.id).json + JSON.stringify(coord.repo.resources.events("folder", tax.id));
  assert.ok(!row.includes("Tax returns") && !row.includes("Work 2027"), "no name reaches the audit service");
  const top = await ana.client.children({ coord: C });
  assert.ok(top.some((x) => x.id === work.id));
  assert.equal(await ana.client.itemName({ ownerKey: owner(ana), item: (await ana.client.children({ coord: C, parent: work.id }))[0] }), "Tax returns");
  await ana.client.renameItem({ coord: C, ownerKey: owner(ana), item: tax, name: "Taxes" });
  const [t2] = await ana.client.children({ coord: C, parent: work.id });
  assert.equal(await ana.client.itemName({ ownerKey: owner(ana), item: t2 }), "Taxes");
  await ana.client.moveItem({ coord: C, kind: "folder", id: tax.id, parent: null });
  assert.equal((await ana.client.children({ coord: C, parent: work.id })).length, 0);
  // Someone else's key cannot open the name.
  await assert.rejects(ana.client.itemName({ ownerKey: randomBytes(32), item: t2 }));
});

test("folders: no cycles, no deeper than 64, no other person's folder as a parent", async () => {
  const a = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "A" });
  const b = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: a.id, name: "B" });
  await refused(() => ana.client.moveItem({ coord: C, kind: "folder", id: a.id, parent: b.id }), /inside itself/);
  await refused(() => ana.client.moveItem({ coord: C, kind: "folder", id: a.id, parent: a.id }), /itself/);
  let parent = null;
  for (let i = 0; i < 64; i++) parent = (await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent, name: "d" + i })).id;
  await refused(() => ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent, name: "too deep" }), /64 deep/);
  const bens = await ben.client.createFolder({ coord: C, ownerKey: owner(ben), name: "Ben" });
  await refused(() => ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: bens.id, name: "into Ben's" }), /does not exist/);
  await refused(() => ana.client.moveItem({ coord: C, kind: "folder", id: bens.id, parent: null }), /Unknown item/);
  await refused(() => ana.client.call(C, "GET", `/v2/coord/resources/folder/${bens.id}`), /Unknown item/);
});

test("logical files: versions, restore an older one, no one else's or deleted stored files", async () => {
  const v1 = await stored(ana), v2 = await stored(ana), v3 = await stored(ana);
  const f = await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), name: "plan.pdf", objectId: v1 });
  await ana.client.addVersion({ coord: C, id: f.id, objectId: v2 });
  let s = await ana.client.addVersion({ coord: C, id: f.id, objectId: v3 });
  assert.equal(s.current, v3); assert.equal(s.versions, 3);
  s = await ana.client.selectVersion({ coord: C, id: f.id, objectId: v1 });
  assert.equal(s.current, v1);
  await refused(() => ana.client.addVersion({ coord: C, id: f.id, objectId: v2 }), /already here/);
  const bensFile = await stored(ben);
  await refused(() => ana.client.addVersion({ coord: C, id: f.id, objectId: bensFile }), /cannot be used/);
  await refused(() => ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), name: "x", objectId: bensFile }), /cannot be used/);
  await refused(() => ana.client.selectVersion({ coord: C, id: f.id, objectId: bensFile }), /not one of this file's/);
});

test("point-in-time restore: a folder goes back to the versions it had at a moment", async () => {
  const dir = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Project" });
  const a1 = await stored(ana), b1 = await stored(ana);
  const fa = await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), parent: dir.id, name: "a.txt", objectId: a1 });
  const fb = await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), parent: dir.id, name: "b.txt", objectId: b1 });
  await new Promise((r) => setTimeout(r, 15));
  const moment = Date.now();
  await new Promise((r) => setTimeout(r, 15));
  const a2 = await stored(ana), b2 = await stored(ana);
  await ana.client.addVersion({ coord: C, id: fa.id, objectId: a2 });
  await ana.client.addVersion({ coord: C, id: fb.id, objectId: b2 });
  const late = await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), parent: dir.id, name: "c.txt", objectId: await stored(ana) });
  const plan = await ana.client.restorePlan({ coord: C, parent: dir.id, at: moment });
  assert.deepEqual(plan.map((p) => [p.id, p.from, p.to]).sort(), [[fa.id, a2, a1], [fb.id, b2, b1]].sort());
  const done = await ana.client.applyRestorePlan({ coord: C, plan });
  assert.ok(done.every((x) => x.ok));
  const now = Object.fromEntries((await ana.client.children({ coord: C, parent: dir.id })).map((x) => [x.id, x.current]));
  assert.equal(now[fa.id], a1); assert.equal(now[fb.id], b1); assert.ok(now[late.id], "a file added after the moment stays");
});

test("Trash for folders and files; the change feed lets another device catch up", async () => {
  const before = (await ana.client.spaceChanges({ coord: C, after: 0 })).next;
  const f = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Old" });
  await ana.client.trashItem({ coord: C, kind: "folder", id: f.id });
  await refused(() => ana.client.trashItem({ coord: C, kind: "folder", id: f.id }), /Trash/);
  await ana.client.restoreItem({ coord: C, kind: "folder", id: f.id });
  const feed = await ana.client.spaceChanges({ coord: C, after: before });
  assert.equal(feed.changes.filter((c) => c.item.id === f.id).length, 1, "one row per item, its latest state");
  assert.equal(feed.changes.find((c) => c.item.id === f.id).item.trash, null);
  assert.ok(feed.next > before);
  // Ben's feed never shows Ana's items.
  const bens = await ben.client.spaceChanges({ coord: C, after: 0 });
  assert.ok(bens.changes.every((c) => c.item.creator === ben.tipId));
});

test("forged, replayed and stale changes are refused", async () => {
  const f = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Mine" });
  const st = await ana.client.call(C, "GET", `/v2/coord/resources/folder/${f.id}`);
  // Signed by Ben's device, naming Ana: refused.
  const forged = RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind: "folder", id: f.id, seq: st.seq + 1, prev: st.head, by: ana.tipId, at: Date.now(), ops: [{ op: "move", parent: null }] }, ben.dev.secretKey);
  await refused(() => ana.client.call(C, "POST", `/v2/coord/resources/folder/${f.id}/changes`, { change: forged }), /signed by the person/);
  // Stale sequence.
  const stale = RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind: "folder", id: f.id, seq: st.seq, prev: st.head, by: ana.tipId, at: Date.now(), ops: [{ op: "move", parent: null }] }, ana.dev.secretKey);
  await refused(() => ana.client.call(C, "POST", `/v2/coord/resources/folder/${f.id}/changes`, { change: stale }), /changed meanwhile/);
  // Dated an hour ago.
  const old = RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind: "folder", id: f.id, seq: st.seq + 1, prev: st.head, by: ana.tipId, at: Date.now() - 3600e3, ops: [{ op: "move", parent: null }] }, ana.dev.secretKey);
  await refused(() => ana.client.call(C, "POST", `/v2/coord/resources/folder/${f.id}/changes`, { change: old }), /dated now/);
  // A second create of the same id.
  const id = b64(randomBytes(16));
  const mk = async (who) => RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind: "folder", id, seq: 1, prev: await resStartHash("folder", id), by: who.tipId, at: Date.now(), ops: [{ op: "create", parent: null, name: { v: 1, iv: "AAAAAAAAAAAAAAAA", ct: "AAAA" }, key: { v: 1, iv: "AAAAAAAAAAAAAAAA", ct: "AAAA" } }] }, who.dev.secretKey);
  await ana.client.call(C, "POST", `/v2/coord/resources/folder/${id}/changes`, { change: await mk(ana) });
  const bensCreate = await mk(ben);
  await refused(() => ben.client.call(C, "POST", `/v2/coord/resources/folder/${id}/changes`, { change: bensCreate }), /Unknown item|changed meanwhile/);
});

test("a folder with 450 items lists in pages", async () => {
  const dir = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Big" });
  for (let i = 0; i < 450; i++) await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: dir.id, name: "f" + i });
  const all = await ana.client.children({ coord: C, parent: dir.id });
  assert.equal(all.length, 450); assert.equal(new Set(all.map((x) => x.id)).size, 450);
});
