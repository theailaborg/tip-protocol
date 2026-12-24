// Shared folder editors and new keys (SPEC section 19): the gaps a review found, tried as an
// attacker, an old page and a busy team would.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person, signInAgain } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { resourceChange as RCHANGE } from "../lib/signed.js";
import { randomBytes } from "../lib/util.js";
import { applyResource, initialResource, resourceAt, MAX_RES_LOG } from "../lib/resources.js";
import { wrapItemKey, unwrapItemKey } from "../lib/resource-crypto.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const net = await startPlaces(2, book, { cfg: () => ({ auditPub: auditSig.publicKey }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w"][i], domain: ["a", "b"][i], org: "lab", account: "acct-" + i }));
const dirs = [], coords = [];
async function startCoord(extra = {}) {
  const d = await mkdtemp(join(tmpdir(), "tip-vault-editors2-")); dirs.push(d);
  const c = await createCoordinator({ dataDir: d, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, ipPerMinute: 100000, resourcePerMinute: 100000, allowEditors: true, ...extra });
  coords.push(c); return { c, C: { url: `http://127.0.0.1:${c.port}`, aud: "audit" } };
}
const main = await startCoord();
const C = main.C;
test.after(async () => { for (const c of coords) await c.close(); await net.stop(); for (const d of dirs) await rm(d, { recursive: true, force: true }); });

const people = {};
for (const [k, t] of Object.entries({ ana: "tip://id/US-b100000000000001", ed: "tip://id/US-b200000000000002", vic: "tip://id/US-b300000000000003", nia: "tip://id/US-b400000000000004", dan: "tip://id/US-b500000000000005", zed: "tip://id/US-b600000000000006", bo: "tip://id/US-b700000000000007" })) people[k] = await person(book, t);
const { ana, ed, vic, nia, dan, zed, bo } = people;
const all = Object.values(people);
const noKey = new Set();
const kemOf = async (t) => (noKey.has(t) ? null : all.find((p) => p.tipId === t).session.shareIdentity.pub);
const owner = (p) => p.session.owner.key;
const ids = (p) => [p.session.owner, p.session.shareIdentity];
const P = () => net.places.map((p) => ({ id: p.id, url: p.url }));
const rd = (b) => (x, y) => b.subarray(x, y);
async function stored(p, coord = C, data = randomBytes(1500)) {
  const up = await p.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner] });
  await p.client.call(coord, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return up.object_id;
}
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };
const get = (p, kind, id, coord = C) => p.client.call(coord, "GET", `/v2/coord/resources/${kind}/${id}`);
const notices = async (p) => (await p.client.call(C, "GET", "/v1/coord/notices")).notices ?? [];
const ringOf = async (p, root, coord = C) => p.client.scopeRing({ ownerKey: owner(p), shareIdentity: p.session.shareIdentity, root: await get(p, "folder", root, coord), coord });
const opens = async (p, id) => (await p.client.download({ place: P()[0], id, identity: ids(p) })).data.length > 0;
const settle = (p, root, { coord = C, client = p.client, kem = kemOf } = {}) => client.settleScope({ coord, places: P(), root, ownerKey: owner(p), identity: ids(p), shareIdentity: p.session.shareIdentity, kemOf: kem });
async function forge(p, kind, id, ops, coord = C) {
  const r = await get(ana, kind, id, coord).catch(() => get(p, kind, id, coord));
  const change = RCHANGE.sign({ t: "tip-vault-resource-change", v: 1, kind, id, seq: r.seq + 1, prev: r.head, by: p.tipId, at: Date.now(), ops }, p.dev.secretKey);
  return p.client.call(coord, "POST", `/v2/coord/resources/${kind}/${id}/changes`, { change });
}
// A shared folder of Ana's with the given members (role per person), all accepted.
async function folder(name, members, coord = C) {
  const f = await ana.client.createFolder({ coord, ownerKey: owner(ana), name });
  await ana.client.shareFolder({ coord, ownerKey: owner(ana), folder: await get(ana, "folder", f.id, coord) });
  for (const [p, role] of members) {
    await ana.client.inviteMember({ coord, ownerKey: owner(ana), root: await get(ana, "folder", f.id, coord), tipId: p.tipId, kemPub: p.session.shareIdentity.pub, role });
    await p.client.acceptFolder({ coord, id: f.id });
  }
  return f;
}
// Change an item's stored state directly, as a broken or dishonest store would.
function tamper(kind, id, fn, c = main.c) {
  const row = c.repo.db.prepare("SELECT json FROM resources WHERE kind = ? AND id = ?").get(kind, id);
  const st = JSON.parse(row.json); fn(st);
  c.repo.db.prepare("UPDATE resources SET json = ? WHERE kind = ? AND id = ?").run(JSON.stringify(st), kind, id);
}
const garbage = { v: 1, iv: "a".repeat(16), ct: "b".repeat(64) };

test("an editor cannot break someone else's item: no wrap over a working one, no new key; settle repairs what it can", async () => {
  const f = await folder("Attack", [[ed, "editor"], [vic, "viewer"]]);
  const ring = await ringOf(ana, f.id);
  const mine = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: f.id, name: "Ana's", ring });
  const er = await ringOf(ed, f.id);
  const edItem = await ed.client.createFolder({ coord: C, ownerKey: owner(ed), parent: f.id, name: "Ed's", ring: er });
  await refused(() => forge(ed, "folder", mine.id, [{ op: "scope-wrap", skey: { ...garbage, root: f.id, epoch: 1 } }]), /an editor wraps only what they added/);
  await refused(() => forge(ed, "folder", mine.id, [{ op: "rename", name: garbage, key: null, skey: { ...garbage, root: f.id, epoch: 1 } }]), /only its creator or the folder's owner gives an item a new key/);
  // The editor may rename it under its existing key, and may rewrap their own item.
  await ed.client.renameItem({ coord: C, item: await get(ed, "folder", mine.id), name: "Ana's (ed)", ring: er });
  await ed.client.scopeWrap({ coord: C, ownerKey: owner(ed), item: await get(ed, "folder", edItem.id), root: await get(ed, "folder", f.id), ring: er });
  assert.equal(await vic.client.itemName({ ring: await ringOf(vic, f.id), item: await get(vic, "folder", mine.id) }), "Ana's (ed)");
  // A wrap broken in the store: the owner's device repairs its own item on a fresh settle; an
  // editor's item with no key the owner holds is reported as broken, not retried forever.
  tamper("folder", mine.id, (st) => { st.skey.ct = "A".repeat(st.skey.ct.length); });
  tamper("folder", edItem.id, (st) => { st.skey.ct = "A".repeat(st.skey.ct.length); });
  const fresh = await signInAgain(book, ana);
  const s = await settle(ana, f.id, { client: fresh.client });
  assert.deepEqual(s.repaired, [mine.id]);
  assert.deepEqual(s.broken.map((x) => x.item_id), [edItem.id]);
  assert.equal(await vic.client.itemName({ ring: await ringOf(vic, f.id), item: await get(vic, "folder", mine.id) }), "Ana's (ed)");
  // The editor's own device repairs its own item from its own key.
  const se = await settle(ed, f.id);
  assert.deepEqual(se.repaired, [edItem.id]);
  assert.equal(await vic.client.itemName({ ring: await ringOf(vic, f.id), item: await get(vic, "folder", edItem.id) }), "Ed's");
  ring.wipe(); er.wipe();
});

test("keys cannot be swapped: unbound wraps only at epoch 1, bound wraps only at their epoch, members only at the newest", async () => {
  const f = await folder("Bound", [[ed, "editor"]]);
  let root = await get(ana, "folder", f.id);
  // This release writes bound wraps from the first sharing; an earlier page's unbound read fails closed.
  assert.equal(root.scope.owner_wrap.v, 2);
  await refused(() => unwrapItemKey(owner(ana), "scope", f.id, root.scope.owner_wrap));
  const K1 = await ana.client.scopeKeyOf({ ownerKey: owner(ana), root });
  // A bound wrap passed off as a later epoch does not open.
  await refused(() => ana.client.scopeKeyOf({ ownerKey: owner(ana), root: { ...root, scope: { ...root.scope, epoch: 3 } } }));
  // An unbound wrap of the old key passed off as epoch 3: not taken as a key to seal with.
  const fake = { ...root, scope: { ...root.scope, epoch: 3, owner_wrap: await wrapItemKey(owner(ana), "scope", f.id, K1) } };
  await refused(() => ana.client.scopeKeyOf({ ownerKey: owner(ana), root: fake }), /needs a new key first/);
  const r = await ana.client.scopeRing({ ownerKey: owner(ana), root: fake });
  assert.equal(r.sealable, false);
  await refused(() => ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: f.id, name: "x", ring: r }), /needs a new key first/);
  // A member's envelope must be for the newest epoch.
  const asEd = await get(ed, "folder", f.id);
  await refused(() => ed.client.memberScopeKey({ shareIdentity: ed.session.shareIdentity, root: { ...asEd, scope: { ...asEd.scope, epoch: 2 } } }), /has not reached you/);
  K1.fill(0); r.wipe();
});

test("a folder shared again by an earlier release (unbound wrap above epoch 1) gets a bound key on the owner's next settle", async () => {
  const f = await folder("Legacy", [[vic, "viewer"]]);
  const ring = await ringOf(ana, f.id);
  const item = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: f.id, name: "inside", ring });
  // Make the store look like an earlier release's re-share: epoch 2, unbound wrap.
  const K = await ana.client.scopeKeyOf({ ownerKey: owner(ana), root: await get(ana, "folder", f.id) });
  const w1 = await wrapItemKey(owner(ana), "scope", f.id, K);
  tamper("folder", f.id, (st) => { st.scope.epoch = 2; st.scope.owner_wrap = w1; st.scope.chain = {}; for (const m of Object.values(st.scope.members)) m.epoch = 2; });
  const s = await settle(ana, f.id);
  assert.equal(s.rotated, true); assert.equal(s.epoch, 3);
  const root = await get(ana, "folder", f.id);
  assert.equal(root.scope.owner_wrap.v, 2);
  assert.equal((await ringOf(ana, f.id)).sealable, true);
  ring.wipe(); K.fill(0); assert.ok(item);
});

test("an item moved from one shared folder to another is wrapped again for the new one", async () => {
  const A = await folder("A", [[ed, "editor"]]), B = await folder("B", [[vic, "viewer"]]);
  const ra = await ringOf(ana, A.id), era = await ringOf(ed, A.id);
  const x = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: A.id, name: "mine to move", ring: ra });
  const y = await ed.client.createFolder({ coord: C, ownerKey: owner(ed), parent: A.id, name: "ed's to move", ring: era });
  await refused(() => ed.client.moveItem({ coord: C, kind: "folder", id: y.id, parent: B.id }), /only inside the shared folder/);
  await ana.client.moveItem({ coord: C, kind: "folder", id: x.id, parent: B.id });
  await ana.client.moveItem({ coord: C, kind: "folder", id: y.id, parent: B.id });
  // Until the owner settles, Vic (only in B) cannot open them; renaming under the old key is refused.
  await refused(async () => vic.client.itemName({ ring: await ringOf(vic, B.id), item: await get(vic, "folder", x.id) }), /another shared folder/);
  await refused(() => forge(ana, "folder", x.id, [{ op: "rename", name: garbage }]), /needs a new key first/);
  const s = await settle(ana, B.id);
  assert.deepEqual(s.repaired.sort(), [x.id, y.id].sort());
  const vr = await ringOf(vic, B.id);
  assert.equal(await vic.client.itemName({ ring: vr, item: await get(vic, "folder", x.id) }), "mine to move");
  assert.equal(await vic.client.itemName({ ring: vr, item: await get(vic, "folder", y.id) }), "ed's to move");
  ra.wipe(); era.wipe(); vr.wipe();
});

test("a folder stopped before this release (no past) and shared again keeps its old items readable", async () => {
  const f = await folder("Old", [[vic, "viewer"]]);
  const ring = await ringOf(ana, f.id);
  const x = await ana.client.createFolder({ coord: C, ownerKey: owner(ana), parent: f.id, name: "from before", ring });
  await ana.client.stopSharing({ coord: C, id: f.id });
  tamper("folder", f.id, (st) => { delete st.past; });
  assert.equal((await get(ana, "folder", f.id)).past, null);
  await ana.client.shareFolder({ coord: C, ownerKey: owner(ana), folder: await get(ana, "folder", f.id), audit: auditSig.publicKey });
  const root = await get(ana, "folder", f.id);
  assert.equal(root.scope.epoch, 2); assert.ok(root.scope.chain["1"]);
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root, tipId: dan.tipId, kemPub: dan.session.shareIdentity.pub });
  await dan.client.acceptFolder({ coord: C, id: f.id });
  assert.equal(await dan.client.itemName({ ring: await ringOf(dan, f.id), item: await get(dan, "folder", x.id) }), "from before");
  ring.wipe();
});

test("races: two devices rotate once; an add during a removal retries with the new key; an invite while a key is owed", async () => {
  const f = await folder("Race", [[ed, "editor"], [vic, "viewer"], [nia, "viewer"]]);
  await nia.client.leaveFolder({ coord: C, id: f.id });
  const two = await signInAgain(book, ana);
  const [a, b] = await Promise.all([ana.client.rotateScopeKey({ coord: C, ownerKey: owner(ana), id: f.id, kemOf }), two.client.rotateScopeKey({ coord: C, ownerKey: owner(ana), id: f.id, kemOf })]);
  assert.equal([a, b].filter((x) => x.skipped).length, 1);
  assert.equal((await get(ana, "folder", f.id)).scope.epoch, 2);
  // Ed holds a ring for epoch 2; Ana removes Vic (epoch 3) before Ed's add arrives.
  const er = await ringOf(ed, f.id);
  const stale = { ...er, refresh: undefined };
  await ana.client.removeMember({ coord: C, id: f.id, tipId: vic.tipId, ownerKey: owner(ana), kemOf });
  const obj = await stored(ed);
  await assert.rejects(ed.client.createFileEntry({ coord: C, ownerKey: owner(ed), parent: f.id, name: "late.txt", objectId: obj, ring: stale }), (e) => e.object_id === obj && e.code === "conflict");
  const added = await ed.client.createFileEntry({ coord: C, ownerKey: owner(ed), parent: f.id, name: "late.txt", objectId: obj, ring: er });
  assert.equal(added.skey.epoch, 3);
  // A key is owed again (Ed's colleague leaves); Ana invites Dan meanwhile; settle covers Dan.
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: await get(ana, "folder", f.id), tipId: nia.tipId, kemPub: nia.session.shareIdentity.pub });
  await nia.client.acceptFolder({ coord: C, id: f.id }); await nia.client.leaveFolder({ coord: C, id: f.id });
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: await get(ana, "folder", f.id), tipId: dan.tipId, kemPub: dan.session.shareIdentity.pub });
  await dan.client.acceptFolder({ coord: C, id: f.id });
  const s = await settle(ana, f.id);
  assert.equal(s.rotated, true); assert.equal(s.epoch, 4);
  const dr = await ringOf(dan, f.id); assert.equal(dr.epoch, 4);
  assert.equal(await dan.client.itemName({ ring: dr, item: await get(dan, "file", added.id) }), "late.txt");
  er.wipe(); dr.wipe();
});

test("a member whose sharing key cannot be found is dropped from a new key, with a notice; an editor makes the key while the owner is away", async () => {
  const f = await folder("Keys", [[ed, "editor"], [zed, "viewer"], [nia, "viewer"]]);
  await nia.client.leaveFolder({ coord: C, id: f.id });
  // A passing lookup failure stops the new key and drops nobody.
  const flaky = async (t) => { if (t === zed.tipId) throw Object.assign(new Error("directory unreachable"), { status: 503 }); return kemOf(t); };
  await refused(() => settle(ed, f.id, { kem: flaky }), /directory unreachable/);
  assert.ok((await get(ana, "folder", f.id)).scope.members[zed.tipId]);
  // Zed has no sharing key any more: Ed's device makes the key without Zed, for Ana in an envelope.
  noKey.add(zed.tipId);
  try {
    const s = await settle(ed, f.id);
    assert.equal(s.rotated, true);
  } finally { noKey.delete(zed.tipId); }
  let root = await get(ana, "folder", f.id);
  assert.equal(root.scope.members[zed.tipId], undefined); assert.ok(root.scope.gone[zed.tipId]);
  assert.equal(root.scope.owner_wrap, null); assert.ok(root.scope.owner_env);
  assert.ok((await notices(ana)).some((n) => n.kind === "folder_dropped" && n.people.includes(zed.tipId)));
  assert.ok(!(await zed.client.scopes({ coord: C })).some((x) => x.root === f.id));
  const { owned } = await ana.client.allScopes({ coord: C });
  assert.equal(owned.find((x) => x.root === f.id).key_waiting, true);
  // Ana opens it with her sharing key, and her next settle makes it her own wrap again.
  const ar = await ringOf(ana, f.id); assert.equal(ar.epoch, 2); ar.wipe();
  await settle(ana, f.id);
  root = await get(ana, "folder", f.id);
  assert.equal(root.scope.owner_wrap.v, 2); assert.equal(root.scope.owner_env, undefined);
  // A viewer cannot make the key.
  await refused(() => forge(vic, "folder", f.id, [{ op: "scope-rotate", owner_env: { kem: "a", iv: "b", ct: "c" }, chain: garbage, wraps: {} }]), /Unknown item/);
});

test("Trash in a shared folder: an editor restores only what they moved to Trash", async () => {
  const f = await folder("Bin", [[ed, "editor"]]);
  const er = await ringOf(ed, f.id);
  const x = await ed.client.createFolder({ coord: C, ownerKey: owner(ed), parent: f.id, name: "x", ring: er });
  await ana.client.trashItem({ coord: C, kind: "folder", id: x.id });
  await refused(() => ed.client.restoreItem({ coord: C, kind: "folder", id: x.id }), /only the person who moved it to Trash/);
  await ana.client.restoreItem({ coord: C, kind: "folder", id: x.id });
  await ed.client.trashItem({ coord: C, kind: "folder", id: x.id });
  await ed.client.restoreItem({ coord: C, kind: "folder", id: x.id });
  er.wipe();
});

test("stopping sharing takes the files back from every member", async () => {
  const f = await folder("Stop", [[ed, "editor"], [vic, "viewer"]]);
  const obj = await stored(ana);
  await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), parent: f.id, name: "a.txt", objectId: obj, ring: await ringOf(ana, f.id) });
  const edObj = await stored(ed);
  await ed.client.createFileEntry({ coord: C, ownerKey: owner(ed), parent: f.id, name: "e.txt", objectId: edObj, ring: await ringOf(ed, f.id) });
  await ed.client.settleFile({ coord: C, places: P(), root: f.id, objectId: edObj, identity: ids(ed), kemOf });
  await settle(ana, f.id);
  assert.ok(await opens(vic, obj) && await opens(vic, edObj) && await opens(ed, obj));
  const r = await ana.client.stopSharing({ coord: C, id: f.id, places: P(), identity: ids(ana) });
  assert.deepEqual(r.failed, []);
  assert.ok(r.taken.some((x) => x.to === vic.tipId && x.object_id === edObj));
  await refused(() => opens(vic, obj)); await refused(() => opens(vic, edObj)); await refused(() => opens(ed, obj));
});

test("settle: one request when nothing changed; a failure is retried; nothing done twice", async () => {
  const f = await folder("Steady", [[ed, "editor"]]);
  const obj = await stored(ana);
  await ana.client.createFileEntry({ coord: C, ownerKey: owner(ana), parent: f.id, name: "a.txt", objectId: obj, ring: await ringOf(ana, f.id) });
  // A new member, whose sharing key lookup fails for a while.
  await ana.client.inviteMember({ coord: C, ownerKey: owner(ana), root: await get(ana, "folder", f.id), tipId: bo.tipId, kemPub: bo.session.shareIdentity.pub });
  const down = async (t) => { if (t === bo.tipId) throw Object.assign(new Error("lookup failed"), { status: 500 }); return kemOf(t); };
  const s1 = await settle(ana, f.id, { kem: down });
  assert.ok(s1.failed.some((x) => x.to === bo.tipId)); assert.ok(s1.granted.some((x) => x.to === ed.tipId));
  const s2 = await settle(ana, f.id);
  assert.deepEqual(s2.granted.map((x) => x.to), [bo.tipId]); assert.deepEqual(s2.failed, []);
  const root = await get(ana, "folder", f.id);
  const s3 = await settle(ana, f.id); const s4 = await ana.client.settleScope({ coord: C, places: P(), root, ownerKey: owner(ana), identity: ids(ana), shareIdentity: ana.session.shareIdentity, kemOf });
  assert.deepEqual([s3.granted.length, s3.taken.length, s3.failed.length, s3.wrapped], [0, 0, 0, 0]);
  assert.equal(s4.requests, 1);
  // settleAll with the folders from allScopes: one owed request per folder.
  const out = await ana.client.settleAll({ coord: C, places: P(), ownerKey: owner(ana), identity: ids(ana), shareIdentity: ana.session.shareIdentity, kemOf });
  assert.equal(out.find((x) => x.root === f.id).requests, 1);
});

test("owners switched off: the editor gives the owner a reader share", async () => {
  const { C: O } = await startCoord({ allowOwners: false });
  const f = await folder("NoOwners", [[ed, "editor"]], O);
  const obj = await stored(ed, O);
  await ed.client.createFileEntry({ coord: O, ownerKey: owner(ed), parent: f.id, name: "e.txt", objectId: obj, ring: await ringOf(ed, f.id, O) });
  const sf = await ed.client.settleFile({ coord: O, places: P(), root: f.id, objectId: obj, identity: ids(ed), kemOf });
  assert.deepEqual(sf.granted.map((g) => `${g.to}:${g.as}`), [`${ana.tipId}:reader`]);
  assert.ok(await opens(ana, obj));
});

test("editors cannot fill the owner's vault", async () => {
  const { c, C: Q } = await startCoord({ editorItemsMax: 2, resItemsMax: 20 });
  const f = await folder("Quota", [[ed, "editor"]], Q);
  const er = await ringOf(ed, f.id, Q);
  await ed.client.createFolder({ coord: Q, ownerKey: owner(ed), parent: f.id, name: "1", ring: er });
  await ed.client.createFolder({ coord: Q, ownerKey: owner(ed), parent: f.id, name: "2", ring: er });
  await refused(() => ed.client.createFolder({ coord: Q, ownerKey: owner(ed), parent: f.id, name: "3", ring: er }), /as many as an editor can/);
  // Another editor, while the owner's vault is within 10% of full.
  await ana.client.setMemberRole({ coord: Q, id: f.id, tipId: ed.tipId, role: "viewer" });
  await ana.client.inviteMember({ coord: Q, ownerKey: owner(ana), root: await get(ana, "folder", f.id, Q), tipId: vic.tipId, kemPub: vic.session.shareIdentity.pub, role: "editor" });
  await vic.client.acceptFolder({ coord: Q, id: f.id });
  while (c.repo.resources.space(ana.tipId).items < 18) await ana.client.createFolder({ coord: Q, ownerKey: owner(ana), name: "filler" });
  await refused(async () => vic.client.createFolder({ coord: Q, ownerKey: owner(vic), parent: f.id, name: "v", ring: await ringOf(vic, f.id, Q) }), /nearly as many/);
  // The owner still adds.
  await ana.client.createFolder({ coord: Q, ownerKey: owner(ana), name: "still mine" });
  er.wipe();
});

test("pure rules: removals and new keys never hit the change cap; a replayed history refuses a stranger's change", async () => {
  let s = await initialResource("folder", "h".repeat(22), ana.tipId);
  const ch = (ops, by = ana.tipId) => ({ body: { t: "tip-vault-resource-change", v: 1, kind: "folder", id: s.id, seq: s.seq + 1, prev: s.head, by, at: Date.now(), ops } });
  const sealed = { iv: "a".repeat(16), ct: "b".repeat(64) }; const env = { kem: "k".repeat(100), iv: "i".repeat(16), ct: "c".repeat(64) };
  s = await applyResource(s, ch([{ op: "create", parent: null, name: sealed, key: sealed }]));
  s = await applyResource(s, ch([{ op: "share-open", owner_wrap: sealed }]));
  s = await applyResource(s, ch([{ op: "member-invite", to: ed.tipId, role: "editor", wrap: env }]));
  s = await applyResource(s, ch([{ op: "member-invite", to: vic.tipId, role: "viewer", wrap: env }]));
  s.seq = MAX_RES_LOG;
  await assert.rejects(applyResource(s, ch([{ op: "member-invite", to: dan.tipId, role: "viewer", wrap: env }])), /too many changes/);
  const t = await applyResource(s, ch([{ op: "member-remove", to: vic.tipId }, { op: "scope-rotate", owner_wrap: sealed, chain: sealed, wraps: { [ed.tipId]: env } }]));
  assert.equal(t.scope.epoch, 2);
  // Replay: a change by someone who was never creator, owner or member is refused.
  let f = await initialResource("file", "i".repeat(22), ana.tipId);
  const c1 = { body: { t: "tip-vault-resource-change", v: 1, kind: "file", id: f.id, seq: 1, prev: f.head, by: ana.tipId, at: 1, ops: [{ op: "create", parent: null, name: sealed, key: sealed, object_id: "o".repeat(22) }] } };
  f = await applyResource(f, c1);
  const c2 = { body: { t: "tip-vault-resource-change", v: 1, kind: "file", id: f.id, seq: 2, prev: f.head, by: zed.tipId, at: 2, ops: [{ op: "version-add", object_id: "p".repeat(22) }] } };
  await assert.rejects(resourceAt("file", f.id, ana.tipId, [{ change: c1 }, { change: c2 }], 10), /could not make it/);
  const ok = await resourceAt("file", f.id, ana.tipId, [{ change: c1 }, { change: c2 }], 10, { signerOk: (tip) => tip === zed.tipId });
  assert.equal(ok.current, "p".repeat(22));
});
