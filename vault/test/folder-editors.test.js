// Shared folder editors and a new folder key when someone leaves (SPEC section 19).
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
import { randomBytes, te, unb64, gcmOpen } from "../lib/util.js";
import { applyResource, initialResource, MAX_MEMBERS } from "../lib/resources.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const dirs = [];
async function startCoord(extra = {}) {
  const d = await mkdtemp(join(tmpdir(), "tip-vault-editors-")); dirs.push(d);
  return createCoordinator({ dataDir: d, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, ipPerMinute: 100000, resourcePerMinute: 100000, allowEditors: true, ...extra });
}
const coord = await startCoord();
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
const others = [];
test.after(async () => { await coord.close(); for (const c of others) await c.close(); await net.stop(); for (const d of dirs) await rm(d, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-a100000000000001"); // the folder's owner
const ed = await person(book, "tip://id/US-ed00000000000002");  // editor
const vic = await person(book, "tip://id/US-0c00000000000003"); // viewer
const nia = await person(book, "tip://id/US-0a00000000000004"); // joins, then leaves
const dan = await person(book, "tip://id/US-da00000000000005"); // joins late
const eve = await person(book, "tip://id/US-ee00000000000006"); // stranger
const everyone = [ana, ed, vic, nia, dan, eve];
const kemOf = async (t) => everyone.find((p) => p.tipId === t).session.shareIdentity.pub;
const owner = (p) => p.session.owner.key;
const ids = (p) => [p.session.owner, p.session.shareIdentity];
const P = () => net.places.map((p) => ({ id: p.id, url: p.url }));
const rd = (b) => (x, y) => b.subarray(x, y);
async function stored(p, data = randomBytes(2000)) {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner] });
  await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return up.object_id;
}
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };
const get = (p, kind, id) => p.client.call(C, "GET", `/v2/coord/resources/${kind}/${id}`);
const notices = async (p) => (await p.client.call(C, "GET", "/v1/coord/notices")).notices ?? [];
const ringOf = async (p, root) => p.client.scopeRing({ ownerKey: owner(p), shareIdentity: p.session.shareIdentity, root: await get(p, "folder", root) });
const opens = async (p, id) => (await p.client.download({ place: P()[0], id, identity: ids(p) })).data.length > 0;
const settle = (p, root) => p.client.settleScope({ coord: C, places: P(), root, ownerKey: owner(p), identity: ids(p), shareIdentity: p.session.shareIdentity, kemOf });
// A change signed by p on any item, for operations the client never offers that person.
async function forge(p, kind, id, ops) {
  const r = await get(p, kind, id).catch(() => get(ana, kind, id));
  const change = RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind, id, seq: r.seq + 1, prev: r.head, by: p.tipId, at: Date.now(), ops }, p.dev.secretKey);
  return p.client.call(C, "POST", `/v2/coord/resources/${kind}/${id}/changes`, { change });
}

let team, plan, planObj, edSub, edFile, edObj, edObj2, oldRingKey, vicFolder;
test("an editor adds a file and a subfolder; the owner and every member open them", async () => {
  team = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), name: "Team" });
  planObj = await stored(ana);
  plan = await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), parent: team.id, name: "plan.xlsx", objectId: planObj });
  await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: await get(ana, "folder", team.id) });
  let root = await get(ana, "folder", team.id);
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root, tipId: ed.tipId, kemPub: ed.session.shareIdentity.pub, role: "editor" });
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: await get(ana, "folder", team.id), tipId: vic.tipId, kemPub: vic.session.shareIdentity.pub });
  assert.ok((await notices(ed)).some((n) => n.kind === "folder_shared" && n.role === "editor"));
  await ed.client.acceptFolder({ coord: C, id: team.id }); await vic.client.acceptFolder({ coord: C, id: team.id });
  // The owner's device settles: its own item gets its folder wrap, its file goes to both people.
  const s0 = await settle(ana, team.id);
  assert.equal(s0.wrapped, 1); assert.equal(s0.rotated, false);
  assert.deepEqual(s0.granted.map((g) => g.to).sort(), [ed.tipId, vic.tipId].sort());
  // Roles, epoch and pending show in the listing.
  const [sc] = await ed.client.scopes({ coord: C });
  assert.equal(sc.role, "editor"); assert.equal(sc.epoch, 1); assert.equal(sc.rotation_pending, false);
  assert.equal(sc.item.scope.members[vic.tipId].role, "viewer");
  const { owned } = await ana.client.allScopes({ coord: C });
  assert.ok(owned.some((x) => x.root === team.id && x.members === 2));
  // The editor adds a subfolder and a file in it, as their own, sealed for the folder.
  const ring = await ringOf(ed, team.id);
  edSub = await ed.client.createFolder({ coord: C, ownerKey: owner(ed), parent: team.id, name: "Ed's notes", ring });
  edObj = await stored(ed);
  edFile = await ed.client.createFileEntry({ coord: C, ownerKey: owner(ed), parent: edSub.id, name: "ed.txt", objectId: edObj, ring });
  assert.equal(edFile.creator, ed.tipId); assert.equal(edFile.space, ana.tipId);
  const sf = await ed.client.settleFile({ coord: C, places: P(), root: team.id, objectId: edObj, identity: ids(ed), kemOf });
  assert.deepEqual(sf.failed, []);
  assert.deepEqual(sf.granted.map((g) => `${g.to}:${g.as}`).sort(), [`${ana.tipId}:owner`, `${vic.tipId}:reader`].sort());
  // Folder grants tell nobody file by file and count toward no daily limit.
  assert.ok(!(await notices(vic)).some((n) => n.object_id === edObj));
  assert.ok(!(await notices(ana)).some((n) => n.object_id === edObj));
  assert.equal(coord.repo.docs.get("shares-sent", ed.tipId, []).length, 0);
  // Everyone opens every name and the file.
  for (const p of [ana, vic, ed]) {
    const r = await ringOf(p, team.id);
    const items = await p.client.scopeItems({ coord: C, id: team.id });
    const names = await Promise.all(items.map((it) => p.client.itemName({ ownerKey: owner(p), ring: r, item: it })));
    assert.deepEqual(names.sort(), ["Ed's notes", "Team", "ed.txt", "plan.xlsx"]);
    assert.ok(await opens(p, edObj)); r.wipe();
  }
  assert.ok(await opens(vic, planObj) && await opens(ed, planObj));
  // The owner's folder lists what the editor added; the editor's own space does not hold it.
  assert.ok((await ana.client.children({ coord: C, parent: team.id })).some((x) => x.id === edSub.id));
  assert.ok((await ana.client.spaceChanges({ coord: C })).changes.some((x) => x.item.id === edFile.id));
  assert.ok(!(await ed.client.spaceChanges({ coord: C })).changes.some((x) => x.item.id === edFile.id));
  ring.wipe();
});

test("an editor uploads a new version of the owner's file; members get it", async () => {
  edObj2 = await stored(ed);
  const r = await ed.client.addVersion({ coord: C, id: plan.id, objectId: edObj2 });
  assert.equal(r.current, edObj2);
  const sf = await ed.client.settleFile({ coord: C, places: P(), root: team.id, objectId: edObj2, identity: ids(ed), kemOf });
  assert.equal(sf.granted.length, 2);
  assert.ok(await opens(vic, edObj2) && await opens(ana, edObj2));
  // The owner reads the whole history, the editor's change included, and it checks out.
  const h = await ana.client.itemHistory({ coord: C, kind: "file", id: plan.id, audit: auditSig.publicKey });
  assert.equal(h.log.length, 3);
  const before = await ana.client.restorePlan({ coord: C, parent: team.id, at: h.log[1].change.body.at, audit: auditSig.publicKey });
  assert.deepEqual(before.map((x) => x.to), [planObj]);
  // Either of them makes the other's version current again.
  assert.equal((await ed.client.selectVersion({ coord: C, id: plan.id, objectId: planObj })).current, planObj);
  assert.equal((await ana.client.selectVersion({ coord: C, id: plan.id, objectId: edObj2 })).current, edObj2);
});

test("a viewer adds and changes nothing", async () => {
  const ring = await ringOf(vic, team.id);
  await refused(() => vic.client.createFolder({ coord: C, ownerKey: owner(vic), parent: team.id, name: "x", ring }), /That folder does not exist/);
  await refused(() => vic.client.addVersion({ coord: C, id: plan.id, objectId: planObj }), /Unknown item/);
  await refused(async () => vic.client.renameItem({ coord: C, item: await get(vic, "file", plan.id), name: "y", ring }), /Unknown item/);
  await refused(() => vic.client.moveItem({ coord: C, kind: "folder", id: edSub.id, parent: team.id }), /Unknown item/);
  ring.wipe();
});

test("an editor cannot invite, remove, change roles, stop sharing, rotate, or move items out", async () => {
  await refused(() => forge(ed, "folder", team.id, [{ op: "member-invite", to: eve.tipId, role: "viewer", wrap: { kem: "a", iv: "b", ct: "c" } }]), /Unknown item|cannot/);
  await refused(() => ed.client.removeMember({ coord: C, id: team.id, tipId: vic.tipId }), /Unknown item/);
  await refused(() => ed.client.setMemberRole({ coord: C, id: team.id, tipId: vic.tipId, role: "editor" }), /Unknown item/);
  await refused(() => ed.client.stopSharing({ coord: C, id: team.id }), /Unknown item/);
  await refused(() => forge(ed, "folder", team.id, [{ op: "rename", name: { iv: "a".repeat(16), ct: "b".repeat(40) } }]), /Unknown item/);
  // Out of the shared folder, or into the editor's own folders: refused.
  await refused(() => ed.client.moveItem({ coord: C, kind: "file", id: plan.id, parent: null }), /only inside the shared folder/);
  const mine = await ed.client.createFolder({ coord: C, ownerKey: owner(ed), name: "Mine" });
  await refused(() => ed.client.moveItem({ coord: C, kind: "file", id: plan.id, parent: mine.id }), /only inside the shared folder/);
  // Inside it: fine, and back.
  await ed.client.moveItem({ coord: C, kind: "file", id: plan.id, parent: edSub.id });
  await ed.client.moveItem({ coord: C, kind: "file", id: plan.id, parent: team.id });
  // An editor renames an item the owner made; the owner still opens it.
  const ring = await ringOf(ed, team.id);
  await ed.client.renameItem({ coord: C, item: await get(ed, "file", plan.id), name: "plan v2.xlsx", ring });
  const ar = await ringOf(ana, team.id);
  assert.equal(await ana.client.itemName({ ownerKey: owner(ana), ring: ar, item: await get(ana, "file", plan.id) }), "plan v2.xlsx");
  ring.wipe(); ar.wipe();
});

test("Trash: the person who added an item and the owner; nobody else", async () => {
  await refused(() => ed.client.trashItem({ coord: C, kind: "file", id: plan.id }), /only the person who added it/);
  await refused(() => vic.client.trashItem({ coord: C, kind: "file", id: edFile.id }), /Unknown item/);
  await ed.client.trashItem({ coord: C, kind: "folder", id: edSub.id });
  await ed.client.restoreItem({ coord: C, kind: "folder", id: edSub.id });
  await ana.client.trashItem({ coord: C, kind: "file", id: edFile.id });
  await refused(() => ed.client.trashItem({ coord: C, kind: "file", id: edFile.id }), /restore it from Trash first|already in Trash/);
  await ana.client.restoreItem({ coord: C, kind: "file", id: edFile.id });
});

test("only the owner changes a role; a viewer made editor adds, made viewer again cannot", async () => {
  await ana.client.setMemberRole({ coord: C, id: team.id, tipId: vic.tipId, role: "editor" });
  assert.ok((await notices(vic)).some((n) => n.kind === "folder_role" && n.role === "editor"));
  await refused(() => ana.client.setMemberRole({ coord: C, id: team.id, tipId: vic.tipId, role: "editor" }), /their role already/);
  await refused(() => ana.client.setMemberRole({ coord: C, id: team.id, tipId: vic.tipId, role: "owner" }), /bad role/);
  const ring = await ringOf(vic, team.id);
  const f = vicFolder = await vic.client.createFolder({ coord: C, ownerKey: owner(vic), parent: team.id, name: "Vic's", ring });
  await ana.client.setMemberRole({ coord: C, id: team.id, tipId: vic.tipId, role: "viewer" });
  await refused(() => vic.client.createFolder({ coord: C, ownerKey: owner(vic), parent: team.id, name: "Again", ring }), /That folder does not exist/);
  await refused(() => vic.client.trashItem({ coord: C, kind: "folder", id: f.id }), /Unknown item/);
  await ana.client.trashItem({ coord: C, kind: "folder", id: f.id });
  ring.wipe();
});

test("removing a member gives the folder a new key: they open nothing added after; the rest open old and new", async () => {
  // Vic keeps the key of epoch 1, as a removed member might.
  const vr = await ringOf(vic, team.id); oldRingKey = new Uint8Array(vr.key); vr.wipe();
  await ana.client.removeMember({ coord: C, id: team.id, tipId: vic.tipId, ownerKey: owner(ana), kemOf });
  let root = await get(ana, "folder", team.id);
  assert.equal(root.scope.epoch, 2); assert.equal(root.scope.rotation_pending, false);
  assert.equal(root.scope.owner_wrap.v, 2); assert.ok(root.scope.chain["1"]);
  assert.ok(root.scope.gone[vic.tipId]);
  // A wrap made for the old key is refused now.
  const ring1 = { root: team.id, epoch: 1, key: oldRingKey };
  await refused(() => ed.client.createFolder({ coord: C, ownerKey: owner(ed), parent: team.id, name: "stale", ring: ring1 }), /newer key/);
  const er = await ringOf(ed, team.id); assert.equal(er.epoch, 2);
  const after = await ed.client.createFileEntry({ coord: C, ownerKey: owner(ed), parent: team.id, name: "after.txt", objectId: await stored(ed), ring: er });
  // The editor opens what was there before (through the chain) and what is new.
  for (const it of await ed.client.scopeItems({ coord: C, id: team.id })) assert.equal(typeof (await ed.client.itemName({ ownerKey: owner(ed), ring: er, item: it })), "string");
  // Vic: no access through the service, and the old key opens no new name or item key.
  await refused(() => vic.client.scopeItems({ coord: C, id: team.id }), /Unknown folder/);
  // Not even what Vic added there while an editor.
  await refused(() => get(vic, "folder", vicFolder.id), /Unknown item/);
  const newItem = await get(ana, "file", after.id);
  assert.equal(newItem.skey.epoch, 2);
  await assert.rejects(gcmOpen(oldRingKey, unb64(newItem.skey.iv), unb64(newItem.skey.ct), te.encode(`tip-vault scope item key v1|${team.id}|2|file|${after.id}`)));
  await assert.rejects(gcmOpen(oldRingKey, unb64(newItem.skey.iv), unb64(newItem.skey.ct), te.encode(`tip-vault scope item key v1|${team.id}|1|file|${after.id}`)));
  // A rename after the removal is sealed under a new item key Vic never had. Only the creator
  // or the owner gives one; an editor renaming the owner's item is refused, here and at the service.
  const planNow = await get(ed, "file", plan.id); assert.equal(planNow.skey.epoch, 1);
  await refused(() => ed.client.renameItem({ coord: C, item: planNow, name: "plan v3.xlsx", ring: er }), /needs a new key first/);
  await refused(() => forge(ed, "file", plan.id, [{ op: "rename", name: { iv: "a".repeat(16), ct: "b".repeat(40) } }]), /needs a new key first/);
  const ar = await ringOf(ana, team.id);
  await ana.client.renameItem({ coord: C, ownerKey: owner(ana), item: await get(ana, "file", plan.id), name: "plan v3.xlsx", ring: ar });
  const renamed = await get(ana, "file", plan.id);
  assert.equal(renamed.skey.epoch, 2); assert.ok(renamed.key);
  assert.equal(await ana.client.itemName({ ownerKey: owner(ana), ring: ar, item: renamed }), "plan v3.xlsx");
  // File shares: each owner's device takes Vic off the files it owns.
  const sa = await settle(ana, team.id), se = await settle(ed, team.id);
  assert.ok(sa.taken.some((x) => x.to === vic.tipId && x.object_id === planObj));
  assert.ok(se.taken.some((x) => x.to === vic.tipId) || sa.taken.some((x) => x.to === vic.tipId && x.object_id === edObj));
  await refused(async () => opens(vic, edObj)); await refused(() => opens(vic, planObj));
  assert.ok(!(await vic.client.scopes({ coord: C })).some((x) => x.root === team.id));
  er.wipe(); ar.wipe();
});

test("a member who leaves leaves the folder waiting for a new key; additions wait until the owner's device settles", async () => {
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: await get(ana, "folder", team.id), tipId: nia.tipId, kemPub: nia.session.shareIdentity.pub });
  await nia.client.acceptFolder({ coord: C, id: team.id });
  await nia.client.leaveFolder({ coord: C, id: team.id });
  const [sc] = (await ed.client.scopes({ coord: C })).filter((x) => x.root === team.id);
  assert.equal(sc.rotation_pending, true);
  const er = await ringOf(ed, team.id);
  await refused(() => ed.client.createFolder({ coord: C, ownerKey: owner(ed), parent: team.id, name: "waits", ring: er }), /needs a new key/);
  await refused(async () => ed.client.addVersion({ coord: C, id: plan.id, objectId: await stored(ed) }), /needs a new key/);
  await refused(async () => ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: team.id, name: "waits too", ring: await ringOf(ana, team.id) }), /needs a new key/);
  // Moving, trash and the member list still work while it waits.
  await ed.client.moveItem({ coord: C, kind: "folder", id: edSub.id, parent: team.id });
  const s = await settle(ana, team.id);
  assert.equal(s.rotated, true); assert.equal(s.epoch, 3);
  er.wipe();
  const er3 = await ringOf(ed, team.id); assert.equal(er3.epoch, 3);
  await ed.client.createFolder({ coord: C, ownerKey: owner(ed), parent: team.id, name: "now", ring: er3 });
  er3.wipe();
});

test("a member who joins later opens what an editor added once a device settles", async () => {
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: await get(ana, "folder", team.id), tipId: dan.tipId, kemPub: dan.session.shareIdentity.pub });
  await dan.client.acceptFolder({ coord: C, id: team.id });
  await refused(() => opens(dan, edObj));
  // The owner is an owner of every file the editor added, so its device settles them all,
  // even with the editor away.
  const out = await ana.client.settleAll({ coord: C, places: P(), ownerKey: owner(ana), identity: ids(ana), shareIdentity: ana.session.shareIdentity, kemOf });
  const mine = out.find((x) => x.root === team.id);
  assert.ok(mine.granted.some((g) => g.to === dan.tipId && g.object_id === edObj));
  assert.ok(await opens(dan, edObj) && await opens(dan, edObj2) && await opens(dan, planObj));
  const dr = await ringOf(dan, team.id);
  for (const it of await dan.client.scopeItems({ coord: C, id: team.id })) assert.equal(typeof (await dan.client.itemName({ ring: dr, item: it })), "string");
  dr.wipe();
  // Nothing more is owed.
  const again = await settle(ed, team.id);
  assert.deepEqual([again.granted.length, again.taken.length, again.failed.length], [0, 0, 0], JSON.stringify(again));
});

test("stopping and sharing again carries the key chain on: what was there still opens", async () => {
  await ana.client.stopSharing({ coord: C, id: team.id });
  const closed = await get(ana, "folder", team.id);
  assert.equal(closed.past.epoch, 3);
  // The owner still opens what the editor added.
  const pr = await ana.client.scopeRing({ ownerKey: owner(ana), root: closed });
  assert.equal(await ana.client.itemName({ ownerKey: owner(ana), ring: pr, item: await get(ana, "file", edFile.id) }), "ed.txt"); pr.wipe();
  await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: closed });
  const root = await get(ana, "folder", team.id);
  assert.equal(root.scope.epoch, 4); assert.ok(root.scope.chain["3"] && root.scope.chain["1"]);
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root, tipId: dan.tipId, kemPub: dan.session.shareIdentity.pub });
  await dan.client.acceptFolder({ coord: C, id: team.id });
  const dr = await ringOf(dan, team.id);
  assert.equal(await dan.client.itemName({ ring: dr, item: await get(dan, "file", edFile.id) }), "ed.txt");
  dr.wipe();
});

test("switch off: no editor role, health says so; viewers work as before", async () => {
  const off = await startCoord({ allowEditors: false }); others.push(off);
  const O = { url: `http://127.0.0.1:${off.port}`, aud: "audit" };
  const h = await (await fetch(O.url + "/v1/coord/health")).json();
  assert.equal(h.features.folder_editors, false);
  assert.equal((await (await fetch(C.url + "/v1/coord/health")).json()).features.folder_editors, true);
  const f = await ana.client.createFolder({ coord: O, ownerKey: owner(ana), name: "Off" });
  await ana.client.shareFolder({ coord: O, ownerKey: owner(ana), folder: await ana.client.call(O, "GET", `/v2/coord/resources/folder/${f.id}`) });
  const root = await ana.client.call(O, "GET", `/v2/coord/resources/folder/${f.id}`);
  await refused(() => ana.client.inviteMember({ coord: O, ownerKey: owner(ana), root, tipId: ed.tipId, kemPub: ed.session.shareIdentity.pub, role: "editor" }), /Editors are switched off/);
  await ana.client.inviteMember({ coord: O, ownerKey: owner(ana), root, tipId: ed.tipId, kemPub: ed.session.shareIdentity.pub });
  await ed.client.acceptFolder({ coord: O, id: f.id });
  await refused(() => ana.client.setMemberRole({ coord: O, id: f.id, tipId: ed.tipId, role: "editor" }), /Editors are switched off/);
  // A removal as earlier releases make it leaves a new key owed; with editors off, nothing waits
  // on it (as before), and a new key can still be made.
  await ana.client.removeMember({ coord: O, id: f.id, tipId: ed.tipId });
  const r2 = await ana.client.call(O, "GET", `/v2/coord/resources/folder/${f.id}`);
  assert.equal(r2.scope.rotation_pending, true);
  await ana.client.createFolder({ coord: O, ownerKey: owner(ana), parent: f.id, name: "still fine" });
  const rot = await ana.client.rotateScopeKey({ coord: O, ownerKey: owner(ana), id: f.id, kemOf });
  assert.equal(rot.scope.epoch, 2); assert.equal(rot.scope.rotation_pending, false);
});

test("rules held in the pure history: roles, every remaining member in a new key, members' own changes", async () => {
  let s = await initialResource("folder", "g".repeat(22), ana.tipId);
  const ch = (ops, by = ana.tipId) => ({ body: { t: "tip-vault-resource-change", v: 1, kind: "folder", id: s.id, seq: s.seq + 1, prev: s.head, by, at: Date.now(), ops } });
  const sealed = { iv: "a".repeat(16), ct: "b".repeat(64) }; const env = { kem: "k".repeat(1500), iv: "i".repeat(16), ct: "c".repeat(64) };
  s = await applyResource(s, ch([{ op: "create", parent: null, name: sealed, key: sealed }]));
  s = await applyResource(s, ch([{ op: "share-open", owner_wrap: sealed }]));
  for (let i = 0; i < MAX_MEMBERS; i++) s.scope.members[`tip://id/US-${i.toString(16).padStart(16, "0")}`] = { role: "editor", status: "accepted" };
  await assert.rejects(applyResource(s, ch([{ op: "member-invite", to: "tip://id/US-ffffffffffffffff", role: "editor", wrap: env }])), /as many people/);
  s.scope.members = {};
  s = await applyResource(s, ch([{ op: "member-invite", to: ed.tipId, role: "editor", wrap: env }]));
  s = await applyResource(s, ch([{ op: "member-invite", to: vic.tipId, role: "viewer", wrap: env }]));
  // An editor signs nothing on the shared folder itself but their own accept or leave.
  await assert.rejects(applyResource(s, ch([{ op: "member-role", to: vic.tipId, role: "editor" }], ed.tipId)), /only the creator/);
  await assert.rejects(applyResource(s, ch([{ op: "member-invite", to: eve.tipId, role: "viewer", wrap: env }], ed.tipId), { rights: "editor" }), /an editor cannot do that/);
  // A new key must reach every remaining member, no more and no fewer.
  const rot = (wraps) => ({ op: "scope-rotate", owner_wrap: sealed, chain: { iv: "a".repeat(16), ct: "c".repeat(64) }, wraps });
  await assert.rejects(applyResource(s, ch([{ op: "member-remove", to: vic.tipId }, rot({ [ed.tipId]: env, [vic.tipId]: env })])), /every remaining member/);
  await assert.rejects(applyResource(s, ch([rot({ [ed.tipId]: env })])), /not waiting for a new key/);
  const t = await applyResource(s, ch([{ op: "member-remove", to: vic.tipId }, rot({ [ed.tipId]: env })]));
  assert.equal(t.scope.epoch, 2); assert.equal(t.scope.rotation_pending, undefined); assert.ok(t.scope.gone[vic.tipId]);
  const u = await applyResource(s, ch([{ op: "member-remove", to: vic.tipId }]));
  assert.equal(u.scope.rotation_pending, true);
});
