// Who pays for what an editor adds to a shared folder (SPEC sections 16 and 19): the folder's
// owner. Tickets name the owner as payer, places count the bytes toward the owner, the ledger
// bills the owner, and the editor's own billing never touches those files.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { randomBytes, equal } from "../lib/util.js";
import { vpSigner, DAY } from "./vp-billing-stub.js";
import { plan, OBJECT_OVERHEAD } from "../lib/format.js";
import { payerDelete as PAYDEL } from "../lib/signed.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const vp = vpSigner();
// Three places; place-2 runs an engine from before payers (its health lacks "payer-ticket").
const net = await startPlaces(3, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, billingPub: vp.pub, region: ["us-e", "eu", "in"][i], domain: ["a", "b", "c"][i] }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "eu", "in"][i], domain: ["a", "b", "c"][i], org: ["a", "b", "c"][i] }));
const oldPlace = net.places[2];
const fetchOld = async (url, opts) => {
  const r = await fetch(url, opts);
  if (!String(url).startsWith(oldPlace.url) || !String(url).endsWith("/v1/vault/health")) return r;
  const h = await r.json(); h.features = h.features.filter((f) => f !== "payer-ticket");
  return new Response(JSON.stringify(h), { status: 200, headers: { "content-type": "application/json" } });
};
const dir = await mkdtemp(join(tmpdir(), "tip-vault-folder-billing-"));
let offset = 0;
const coord = await createCoordinator({ dataDir: dir, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, ipPerMinute: 100000, resourcePerMinute: 100000, allowEditors: true, now: () => Date.now() + offset, billingPub: vp.pub, billingDeletions: { dryRun: false }, closedTestBytes: 10_000_000, fetch: fetchOld });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(dir, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-c100000000000001"); // folder owner
const ben = await person(book, "tip://id/US-c200000000000002"); // editor
const vic = await person(book, "tip://id/US-c300000000000003"); // viewer
const cy = await person(book, "tip://id/US-c400000000000004");  // a folder owner whose account is deleted
const all = [ana, ben, vic, cy];
const kemOf = async (t) => all.find((p) => p.tipId === t).session.shareIdentity.pub;
const owner = (p) => p.session.owner.key;
const ids = (p) => [p.session.owner, p.session.shareIdentity];
const rd = (b) => (x, y) => b.subarray(x, y);
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };
const post = (path, body) => fetch(C.url + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }).then(async (r) => ({ status: r.status, body: await r.json() }));
const get = (p, kind, id) => p.client.call(C, "GET", `/v2/coord/resources/${kind}/${id}`);
const ringOf = async (p, root) => p.client.scopeRing({ ownerKey: owner(p), shareIdentity: p.session.shareIdentity, root: await get(p, "folder", root), coord: C });
const seq = {}; const standing = async (p, s) => { seq[p.tipId] = (seq[p.tipId] ?? 0) + 1; const r = await post("/v1/coord/standing", vp.standing({ tip_id: p.tipId, since: Date.now() + offset, seq: seq[p.tipId], ...s })); assert.equal(r.status, 200, JSON.stringify(r.body)); };
const ledger = (oid) => coord.billing.entries().filter((e) => e.object_id === oid);
async function own(p, size = 3000, place = net.places[0]) {
  const data = randomBytes(size);
  const up = await p.client.upload({ place, slot: 0, length: size, readData: rd(data), recipients: [p.session.owner] });
  await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: place.id, slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return up.object_id;
}
// An editor's upload into a shared folder: a ticket naming the folder, passed whole to upload.
async function forFolder(p, folderId, size = 4000, place = net.places[0]) {
  const data = randomBytes(size); let answer = null;
  const up = await p.client.upload({ place, slot: 0, length: size, readData: rd(data), recipients: [p.session.owner], getTicket: async (id) => (answer = await p.client.uploadTicket({ coord: C, id, placeId: place.id, folderId, bytes: size })) });
  await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: place.id, slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { id: up.object_id, payer: answer.payer, data, size };
}
async function sharedFolder(p, members, name = "Team") {
  const f = await p.client.createFolder({ coord: C, ownerKey: owner(p), name });
  await p.client.shareFolder({ coord: C, ownerKey: owner(p), folder: await get(p, "folder", f.id) });
  for (const [m, role] of members) {
    await p.client.inviteMember({ coord: C, ownerKey: owner(p), root: await get(p, "folder", f.id), tipId: m.tipId, kemPub: m.session.shareIdentity.pub, role });
    await m.client.acceptFolder({ coord: C, id: f.id });
  }
  return f;
}

let team, benOwnObj, added, entry;
test("an editor without room of their own adds a file to the owner's folder: billed to the owner", async () => {
  benOwnObj = await own(ben, 3000);
  team = await sharedFolder(ana, [[ben, "editor"], [vic, "viewer"]]);
  // Ben's own storage: a plan of 1,000 bytes. His own uploads no longer fit.
  await standing(ben, { state: "active", cap_bytes: 1000 });
  await refused(() => own(ben, 3000), /over your storage allowance|allowance/);
  added = await forFolder(ben, team.id, 4000);
  assert.equal(added.payer, ana.tipId);
  // Not billed to anyone until it is in the folder.
  assert.deepEqual(ledger(added.id), []);
  entry = await ben.client.createFileEntry({ coord: C, ownerKey: owner(ben), parent: team.id, name: "b.txt", objectId: added.id, ring: await ringOf(ben, team.id) });
  const rows = ledger(added.id);
  assert.equal(rows.length, 1); assert.equal(rows[0].tip_id, ana.tipId); assert.equal(rows[0].bytes, 4000);
  // The page sees who pays: on the file's status and on the folder item.
  assert.equal((await ben.client.status(C, added.id)).payer, ana.tipId);
  assert.equal(entry.payer, ana.tipId);
  assert.equal((await ana.client.children({ coord: C, parent: team.id })).find((x) => x.id === entry.id).payer, ana.tipId);
  // The place keeps it billed to Ana, and so does the second copy.
  const copies = (await coord.load(added.id)).copies.map((c) => c.place_id);
  assert.equal(copies.length, 2); assert.ok(!copies.includes(oldPlace.id), "never at a place that cannot bill a payer");
  for (const pid of copies) assert.equal((await ben.client.meta(net.places.find((x) => x.id === pid), added.id)).payer, ana.tipId);
  // It goes to the folder's people as usual, the owner as an owner of it.
  const sf = await ben.client.settleFile({ coord: C, places: net.places, root: team.id, objectId: added.id, identity: ids(ben), kemOf });
  assert.deepEqual(sf.failed, []);
});

test("a version an editor adds is billed to the owner too; a folder ticket is not a free pass elsewhere", async () => {
  const v2 = await forFolder(ben, team.id, 2500);
  await ben.client.addVersion({ coord: C, id: entry.id, objectId: v2.id });
  assert.equal(ledger(v2.id)[0].tip_id, ana.tipId);
  // Uploaded for the folder, then tried in Ben's own vault: refused.
  const stray = await forFolder(ben, team.id, 2000);
  await refused(() => ben.client.createFileEntry({ coord: C, ownerKey: owner(ben), name: "mine.txt", objectId: stray.id }), /can only be added there/);
  // Never added within a day: removed at every place, billed to nobody.
  const o = await coord.load(stray.id); o.created_at -= 2 * DAY; await coord.save(o);
  await coord.auditAll();
  assert.equal((await coord.load(stray.id)).tombstoned, true); assert.deepEqual(ledger(stray.id), []);
  await refused(() => ben.client.download({ place: net.places[0], id: stray.id, identity: ids(ben) }));
  // A viewer gets no ticket for the folder.
  await refused(() => vic.client.uploadTicket({ coord: C, id: "x".repeat(22), placeId: "place-0", folderId: team.id }), /cannot add files/);
});

test("the owner's storage applies: on hold or full, the editor's additions are refused; the audit service counts as places do", async () => {
  // Counted as places count: stored size plus the per-file overhead, so what passes here fits there.
  const charge = (b) => plan(b).storedLen + OBJECT_OVERHEAD;
  const used = coord.billing.liveAdds(ana.tipId).reduce((a, e) => a + charge(e.bytes), 0);
  // Slack for what only places see: a deleted file counts there until it is purged.
  await standing(ana, { state: "active", cap_bytes: used + charge(2000) + 200_000 });
  await refused(() => ben.client.uploadTicket({ coord: C, id: "w".repeat(22), placeId: "place-0", folderId: team.id, bytes: 300_000 }), /no storage room/);
  const small = await forFolder(ben, team.id, 2000);
  await ben.client.createFileEntry({ coord: C, ownerKey: owner(ben), parent: team.id, name: "small.txt", objectId: small.id, ring: await ringOf(ben, team.id) });
  await standing(ana, { state: "hold_unpaid", hold_ends: Date.now() + 90 * DAY });
  await refused(() => ben.client.uploadTicket({ coord: C, id: "y".repeat(22), placeId: "place-0", folderId: team.id, bytes: 10 }), /no storage room/);
  await refused(async () => ben.client.createFolder({ coord: C, ownerKey: owner(ben), parent: team.id, name: "x", ring: await ringOf(ben, team.id) }), /no storage room/);
  await standing(ana, { state: "active", cap_bytes: 50_000_000 });
});

test("an old place still takes owners' own uploads; it is never chosen for a payer's file", async () => {
  const mine = await own(ana, 3000, oldPlace);
  assert.equal(ledger(mine)[0].tip_id, ana.tipId);
  await refused(() => ben.client.uploadTicket({ coord: C, id: "z".repeat(22), placeId: oldPlace.id, folderId: team.id, bytes: 10 }), /cannot keep files for a shared folder's owner yet/);
});

test("removing the editor or stopping sharing leaves the files billed to the owner", async () => {
  const before = coord.billing.entries().length;
  await ana.client.removeMember({ coord: C, id: team.id, tipId: ben.tipId, ownerKey: owner(ana), kemOf });
  assert.equal(coord.billing.entries().length, before, "no ledger change");
  assert.equal((await ana.client.status(C, added.id)).payer, ana.tipId);
});

test("the editor deleted for non-payment: their own files go, files billed to the owner stay", async () => {
  const T = Date.now(), hs = T - 95 * DAY, he = hs + 90 * DAY;
  offset = -95 * DAY; try { await standing(ben, { state: "hold_unpaid", since: hs, hold_ends: he }); } finally { offset = 0; }
  const r = await post("/v1/coord/billing/delete", vp.order({ tip_id: ben.tipId, hold_start: hs, hold_end: he, at: T, dry_run: false }));
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(r.body.files.map((f) => f.object_id), [benOwnObj]);
  assert.equal((await coord.load(added.id)).tombstoned, false);
  assert.ok(equal((await ana.client.download({ place: net.places[0], id: added.id, identity: ids(ana) })).data, added.data));
  // A place refuses Ben's order for a file billed to Ana, whatever the audit service says.
  const { createClient } = await import("../lib/client.js");
  const { serviceDelete: SDEL } = await import("../lib/signed.js");
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  const order = vp.order({ tip_id: ben.tipId, hold_start: hs, hold_end: he, at: T, dry_run: false });
  const { sha256hex } = await import("../lib/vpsig.js"); const { canon } = await import("../lib/util.js");
  const sd = SDEL.sign({ t: "tip-vault-service-delete", v: 1, object_id: added.id, tip_id: ben.tipId, order_id: order.body.order_id, order_sha256: sha256hex(canon(order.body)), at: Date.now() }, auditSig.secretKey);
  await refused(() => svc.call(net.places[0], "DELETE", `/v1/vault/objects/${added.id}`, { billing_order: order, service_delete: sd }), /does not cover this file/);
});

test("ledger totals per person: every file once, each to its payer", async () => {
  const adds = coord.billing.entries().filter((e) => e.kind === "add");
  assert.equal(new Set(adds.map((e) => e.object_id)).size, adds.length, "no file counted twice");
  const sum = (tip) => coord.billing.storedNow(tip);
  const live = (tip) => adds.filter((e) => e.tip_id === tip && !coord.billing.entries().some((r) => r.kind === "remove" && r.object_id === e.object_id)).reduce((a, e) => a + e.bytes, 0);
  assert.equal(sum(ana.tipId), live(ana.tipId)); assert.equal(sum(ben.tipId), 0);
  assert.ok(adds.filter((e) => e.tip_id === ana.tipId).some((e) => e.object_id === added.id));
});

test("the owner moves a file billed to them to Trash without the creator; restorable 30 days, then gone", async () => {
  const notices = async (p) => (await p.client.call(C, "GET", "/v1/coord/notices")).notices ?? [];
  // The history names Ana as payer; nobody can name someone else, and Vic cannot trash it.
  assert.equal((await ana.client.status(C, added.id)).file.payer, ana.tipId);
  await refused(() => ben.client.propose({ coord: C, id: added.id, ops: [{ op: "payer", to: vic.tipId }] }), /not who this file is billed to|already names/);
  await refused(() => vic.client.payerTrash({ coord: C, id: added.id }), /Unknown file/);
  // Ana alone moves it to Trash; Ben, its creator, hears; nothing leaves the bill yet.
  await ana.client.payerTrash({ coord: C, id: added.id });
  let st = (await ana.client.status(C, added.id)).file;
  assert.equal(st.trash.by, ana.tipId); assert.equal(st.trash.until - st.trash.at, 30 * DAY);
  assert.ok((await notices(ben)).some((n) => n.kind === "trashed" && n.object_id === added.id));
  assert.deepEqual(ledger(added.id).map((e) => e.kind), ["add"]);
  // Places keep it until day 30; the payer still opens it, and the payer or the creator restores it.
  assert.ok(equal((await ana.client.download({ place: net.places[0], id: added.id, identity: ids(ana) })).data, added.data));
  await ana.client.payerRestore({ coord: C, id: added.id });
  await ana.client.payerTrash({ coord: C, id: added.id });
  await ben.client.restore({ coord: C, id: added.id });
  await ana.client.payerTrash({ coord: C, id: added.id });
  // The audit service's removal statement no longer deletes a file its people have.
  const { createClient } = await import("../lib/client.js");
  const svc = createClient({ tipId: "service", deviceSk: auditSig.secretKey, cert: null, service: true });
  const pd = PAYDEL.sign({ t: "tip-vault-payer-delete", v: 1, object_id: added.id, payer: ana.tipId, at: Date.now() }, auditSig.secretKey);
  await refused(() => svc.call(net.places[0], "DELETE", `/v1/vault/objects/${added.id}`, { payer_delete: pd }), /goes through Trash/);
  st = (await ana.client.status(C, added.id)).file;
  // Past its Trash date: deleted for good, the bill ends on that date.
  offset = 31 * DAY; try { await coord.auditAll(); } finally { offset = 0; }
  const rm = ledger(added.id).find((e) => e.kind === "remove");
  assert.equal(rm.tip_id, ana.tipId); assert.equal(rm.source, "trash"); assert.equal(rm.at_ms, st.trash.until);
});

test("the folder owner's account deletion takes the editor's files with the owner's", async () => {
  // Cy's folder, Ben (paid again) as editor; Cy's account is deleted after a 90-day hold.
  await standing(ben, { state: "active", cap_bytes: 1000 });
  const T = Date.now(), hs = T - 95 * DAY, he = hs + 90 * DAY;
  const f = await sharedFolder(cy, [[ben, "editor"]], "Cy's");
  const cyOwn = await own(cy, 2000);
  const benFile = await forFolder(ben, f.id, 3000);
  await ben.client.createFileEntry({ coord: C, ownerKey: owner(ben), parent: f.id, name: "e.txt", objectId: benFile.id, ring: await ringOf(ben, f.id) });
  offset = -95 * DAY; try { await standing(cy, { state: "hold_unpaid", since: hs, hold_ends: he }); } finally { offset = 0; }
  const r = await post("/v1/coord/billing/delete", vp.order({ tip_id: cy.tipId, hold_start: hs, hold_end: he, at: T, dry_run: false }));
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(r.body.files.map((x) => x.object_id).sort(), [cyOwn, benFile.id].sort());
  assert.ok(r.body.files.every((x) => x.places.every((p) => p.ok)), JSON.stringify(r.body.files));
  assert.ok(r.body.receipts.some((x) => x.body.owner === ben.tipId));
  assert.equal(ledger(benFile.id).find((e) => e.kind === "remove").tip_id, cy.tipId);
});
