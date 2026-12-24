// The folder owner pays for what editors add (SPEC sections 16 and 19): the gaps a review found.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit } from "../lib/client.js";
import { kem, sig } from "../lib/pq.js";
import { randomBytes } from "../lib/util.js";
import { vpSigner, DAY, startUsageIntake } from "./vp-billing-stub.js";
import { signRequest } from "../lib/request.js";
import { receipt as RECEIPT } from "../lib/signed.js";
import { billedBytes } from "../coordinator/billing.js";
import { plan, OBJECT_OVERHEAD } from "../lib/format.js";

const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
const vp = vpSigner();
const net = await startPlaces(3, book, { cfg: (i) => ({ auditPub: auditSig.publicKey, billingPub: vp.pub, region: ["us-e", "eu", "in"][i], domain: ["a", "b", "c"][i] }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "eu", "in"][i], domain: ["a", "b", "c"][i], org: ["a", "b", "c"][i] }));
// Places whose health says they run an engine from before payers.
const oldUrls = new Set([net.places[2].url]);
const fetchOld = async (url, opts) => {
  const r = await fetch(url, opts);
  if (![...oldUrls].some((u) => String(url).startsWith(u)) || !String(url).endsWith("/v1/vault/health")) return r;
  const h = await r.json(); h.features = h.features.filter((f) => f !== "payer-ticket");
  return new Response(JSON.stringify(h), { status: 200, headers: { "content-type": "application/json" } });
};
const dirs = [], coords = [];
async function startCoord(extra = {}, dir = null) {
  const d = dir ?? await mkdtemp(join(tmpdir(), "tip-vault-fbr-")); if (!dir) dirs.push(d);
  const c = await createCoordinator({ dataDir: d, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, ipPerMinute: 100000, resourcePerMinute: 100000, allowEditors: true, billingPub: vp.pub, billingDeletions: { dryRun: false }, closedTestBytes: 50_000_000, fetch: fetchOld, featuresTtlMs: 0, ...extra });
  coords.push(c); return { c, C: { url: `http://127.0.0.1:${c.port}`, aud: "audit" }, d };
}
const main = await startCoord();
const { c: coord, C } = main;
test.after(async () => { for (const c of coords) { try { await c.close(); } catch {} } await net.stop(); for (const d of dirs) await rm(d, { recursive: true, force: true }); });

const ana = await person(book, "tip://id/US-d100000000000001"); // folder owner
const ben = await person(book, "tip://id/US-d200000000000002"); // editor
const vic = await person(book, "tip://id/US-d300000000000003"); // viewer
const all = [ana, ben, vic];
const kemOf = async (t) => all.find((p) => p.tipId === t).session.shareIdentity.pub;
const owner = (p) => p.session.owner.key;
const ids = (p) => [p.session.owner, p.session.shareIdentity];
const rd = (b) => (x, y) => b.subarray(x, y);
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };
const seqs = {};
const standing = async (Cx, p, s) => { const k = Cx.url + p.tipId; seqs[k] = (seqs[k] ?? 0) + 1; const r = await fetch(Cx.url + "/v1/coord/standing", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(vp.standing({ tip_id: p.tipId, since: Date.now(), seq: seqs[k], ...s })) }); assert.equal(r.status, 200, await r.text()); };
const get = (p, kind, id, Cx = C) => p.client.call(Cx, "GET", `/v2/coord/resources/${kind}/${id}`);
const ringOf = async (p, root, Cx = C) => p.client.scopeRing({ ownerKey: owner(p), shareIdentity: p.session.shareIdentity, root: await get(p, "folder", root, Cx), coord: Cx });
const ledger = (c, id) => c.billing.entries().filter((e) => e.object_id === id || e.object_id.startsWith(id + "_k"));
const opens = async (p, id, place = net.places[0]) => (await p.client.download({ place, id, identity: ids(p) })).data.length > 0;
const regObj = async (p, up, placeId, Cx = C) => p.client.call(Cx, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: placeId, slot: 0 }, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
// An editor's upload into a folder: { id, data }. register: false leaves it uploaded only.
async function forFolder(p, folderId, size = 3000, { Cx = C, place = net.places[0], register = true, ticketBytes = size, sendTicket = true } = {}) {
  const data = randomBytes(size);
  const up = await p.client.upload({ place, slot: 0, length: size, readData: rd(data), recipients: [p.session.owner], getTicket: async (id) => { const t = await p.client.uploadTicket({ coord: Cx, id, placeId: place.id, folderId, bytes: ticketBytes }); return sendTicket ? t : null; } });
  if (register) await regObj(p, up, place.id, Cx);
  return { id: up.object_id, data, up };
}
async function sharedFolder(o, members, name = "Team", Cx = C) {
  const f = await o.client.createFolder({ coord: Cx, ownerKey: owner(o), name });
  await o.client.shareFolder({ coord: Cx, ownerKey: owner(o), folder: await get(o, "folder", f.id, Cx) });
  for (const [m, role, limitBytes] of members) {
    await o.client.inviteMember({ coord: Cx, ownerKey: owner(o), root: await get(o, "folder", f.id, Cx), tipId: m.tipId, kemPub: m.session.shareIdentity.pub, role, limitBytes });
    await m.client.acceptFolder({ coord: Cx, id: f.id });
  }
  return f;
}
const addEntry = async (p, folderId, objectId, name = "f.txt", Cx = C) => p.client.createFileEntry({ coord: Cx, ownerKey: owner(p), parent: folderId, name, objectId, ring: await ringOf(p, folderId, Cx) });

let team;
test("HIGH 1: once the payer moves a file to Trash only the payer restores it; nobody moves the bill to the creator", async () => {
  team = await sharedFolder(ana, [[ben, "editor"], [vic, "viewer"]]);
  const f = await forFolder(ben, team.id);
  await addEntry(ben, team.id, f.id);
  await ben.client.settleFile({ coord: C, places: net.places, root: team.id, objectId: f.id, identity: ids(ben), kemOf });
  await ana.client.removeMember({ coord: C, id: team.id, tipId: ben.tipId, ownerKey: owner(ana), kemOf });
  await ana.client.payerTrash({ coord: C, id: f.id });
  await refused(() => ben.client.restore({ coord: C, id: f.id }), /only the payer restores it/);
  await refused(() => ben.client.askRestore({ coord: C, id: f.id }), /only the payer restores it/);
  await refused(() => ben.client.propose({ coord: C, id: f.id, ops: [{ op: "keep" }] }), /unknown operation/);
  assert.equal(ben.client.keepAtMyCost, undefined);
  // Ben, still its creator and an owner, can download it until day 30.
  assert.ok(await opens(ben, f.id));
  assert.deepEqual(ledger(coord, f.id).map((e) => [e.kind, e.tip_id]), [["add", ana.tipId]]);
  await ana.client.payerRestore({ coord: C, id: f.id });
});

test("HIGH 2: a ticket again never changes the payer; a file uploaded without its payer ticket is not registered", async () => {
  const id = "a".repeat(43);
  const f2 = await sharedFolder(ana, [[ben, "editor"]], "Two");
  const t1 = await ben.client.uploadTicket({ coord: C, id, placeId: "place-0", folderId: f2.id, bytes: 10 });
  assert.equal(t1.payer, ana.tipId);
  await refused(() => ben.client.uploadTicket({ coord: C, id, placeId: "place-0" }), /ticket for another folder/);
  // Uploaded with the payer ticket held back: the place bills Ben, the vault expected Ana: refused.
  const x = await forFolder(ben, f2.id, 2000, { register: false, sendTicket: false });
  await refused(() => regObj(ben, x.up, "place-0"), /not uploaded with the ticket/);
  // A payer ticket says how large the file is.
  await refused(() => ben.client.uploadTicket({ coord: C, id: "b".repeat(43), placeId: "place-0", folderId: f2.id }), /how large the file is/);
  // And the place holds the file to it.
  await refused(() => forFolder(ben, f2.id, 300_000, { ticketBytes: 1000 }), /larger than its upload ticket allows/);
});

test("MEDIUM 3/4: a file waiting for its folder is shared with nobody; after a day it is attached or removed, never billed to its creator", async () => {
  const f3 = await sharedFolder(ana, [[ben, "editor"], [vic, "viewer"]], "Three");
  const w = await forFolder(ben, f3.id);
  await refused(() => ben.client.share({ coord: C, places: net.places, id: w.id, identity: ids(ben), recipientTipId: vic.tipId, recipientKemPub: vic.session.shareIdentity.pub }), /into its shared folder first/);
  // The place keeps it waiting for registration whatever its ticket switch, until the vault registers it.
  const unreg = await forFolder(ben, f3.id, 1500, { register: false });
  assert.equal((await ben.client.library(net.places[0])).objects.find((o) => o.object_id === unreg.id)?.unregistered, true);
  // Not added within a day: removed, billed to nobody.
  let o = await coord.load(w.id); o.created_at -= 2 * DAY; await coord.save(o);
  const gone = await forFolder(ben, f3.id);
  // Shared all the same (impossible here; an altered store): left as it is and logged, never billed to its creator.
  o = await coord.load(gone.id); o.state.shared_ever = true; o.created_at -= 2 * DAY; await coord.save(o);
  await coord.auditAll();
  assert.equal((await coord.load(w.id)).tombstoned, true); assert.deepEqual(ledger(coord, w.id), []);
  o = await coord.load(gone.id);
  assert.equal(o.tombstoned, false); assert.equal(o.payer_pending, ana.tipId); assert.deepEqual(ledger(coord, gone.id), []);
  assert.ok(o.events.some((e) => /shared all the same: not removed/.test(e.what)));
  // A file a folder item points at but still waiting (a crash between the two writes): attached.
  const z = await forFolder(ben, f3.id);
  await addEntry(ben, f3.id, z.id);
  o = await coord.load(z.id); o.payer_pending = o.payer; delete o.payer; o.bill = { rb: { created_at: 1, stored_len: 1, n: 1, plain_len: 3000 }, stored_at: 1 }; o.created_at -= 2 * DAY; await coord.save(o);
  await coord.auditAll();
  o = await coord.load(z.id);
  assert.equal(o.payer, ana.tipId); assert.equal(o.tombstoned, false);
});

test("MEDIUM 4: after a crash between the folder change and its billing, the next start bills the folder's owner", async () => {
  const s = await startCoord({ fetch: fetchOld }); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Crash", X);
  const up = await forFolder(ben, f.id, 2000, { Cx: X });
  await addEntry(ben, f.id, up.id, "c.txt", X);
  // Undo the billing as if the service stopped right after the folder change.
  const o = await s.c.load(up.id); o.payer_pending = o.payer; delete o.payer; o.bill = { rb: { created_at: Date.now(), stored_len: 1, n: 1, plain_len: 2000 }, stored_at: Date.now() }; await s.c.save(o);
  await s.c.close();
  const again = await startCoord({ fetch: fetchOld }, s.d);
  assert.equal((await again.c.load(up.id)).payer, ana.tipId);
});

test("MEDIUM 5/9: tickets reserve the owner's room; one editor's waiting uploads are capped; a removed editor's tickets are revoked", async () => {
  const s = await startCoord({ payerPendingMax: 550_000 }); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Room", X);
  const pre = await forFolder(ben, f.id, 2000, { Cx: X, register: false });
  await ben.client.uploadTicket({ coord: X, id: "c".repeat(43), placeId: "place-0", folderId: f.id, bytes: 100_000 });
  await ben.client.uploadTicket({ coord: X, id: "d".repeat(43), placeId: "place-0", folderId: f.id, bytes: 100_000 });
  await refused(() => ben.client.uploadTicket({ coord: X, id: "e".repeat(43), placeId: "place-0", folderId: f.id, bytes: 100_000 }), /too much waiting/);
  // The owner's room counts what tickets reserve: room for the two reserved, not for a larger one.
  const charge = (b) => plan(b).storedLen + OBJECT_OVERHEAD;
  await standing(X, ana, { state: "active", cap_bytes: 2 * charge(100_000) + charge(2000) + 1000 });
  const t = await ben.client.uploadTicket({ coord: X, id: "c".repeat(43), placeId: "place-0", folderId: f.id, bytes: 100_000 });
  assert.equal(t.ticket.body.max_stored, plan(100_000).storedLen);
  await refused(() => ben.client.uploadTicket({ coord: X, id: "c".repeat(43), placeId: "place-0", folderId: f.id, bytes: 150_000 }), /no storage room/);
  await standing(X, ana, { state: "active", cap_bytes: 50_000_000 });
  // Ben removed: his open payer tickets go, so their uploads can never be registered.
  await ana.client.removeMember({ coord: X, id: f.id, tipId: ben.tipId, ownerKey: owner(ana), kemOf });
  await refused(() => regObj(ben, pre.up, "place-0", X), /not uploaded with the ticket/);
});

test("MEDIUM 7: the editor's own hold does not stop sharing a file billed to the folder's owner", async () => {
  const s = await startCoord(); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"], [vic, "viewer"]], "Hold", X);
  const up = await forFolder(ben, f.id, 2000, { Cx: X });
  await addEntry(ben, f.id, up.id, "h.txt", X);
  await standing(X, ben, { state: "hold_unpaid", hold_ends: Date.now() + 90 * DAY });
  const sf = await ben.client.settleFile({ coord: X, places: net.places, root: f.id, objectId: up.id, identity: ids(ben), kemOf });
  assert.deepEqual(sf.failed, []); assert.equal(sf.granted.length, 2);
});

test("MEDIUM 8: versions count toward an editor's item cap; the owner's storage limit for an editor", async () => {
  const s = await startCoord({ editorItemsMax: 2 }); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor", 350_000]], "Limits", X);
  const a = await forFolder(ben, f.id, 2000, { Cx: X });
  const item = await addEntry(ben, f.id, a.id, "v.txt", X);
  const b = await forFolder(ben, f.id, 2000, { Cx: X });
  await ben.client.addVersion({ coord: X, id: item.id, objectId: b.id });
  const c = await forFolder(ben, f.id, 2000, { Cx: X });
  await refused(() => ben.client.addVersion({ coord: X, id: item.id, objectId: c.id }), /as many as an editor can/);
  // 350,000 bytes for Ben here, counted as places count: two files in the folder and one waiting (about 300 KB) leave no room for 100 KB more.
  await refused(() => ben.client.uploadTicket({ coord: X, id: "f".repeat(43), placeId: "place-0", folderId: f.id, bytes: 100_000 }), /storage the folder's owner lets you use/);
  // The owner raises it with the same role.
  await ana.client.setMemberRole({ coord: X, id: f.id, tipId: ben.tipId, role: "editor", limitBytes: 5_000_000 });
  await ben.client.uploadTicket({ coord: X, id: "f".repeat(43), placeId: "place-0", folderId: f.id, bytes: 100_000 });
  assert.equal((await get(ben, "folder", f.id, X)).scope.members[ben.tipId].limit_bytes, 5_000_000);
});

test("LOW 12/15: billed no earlier than this month; a payer upload goes only into the folder it was made for", async () => {
  const s = await startCoord(); const X = s.C;
  const A = await sharedFolder(ana, [[ben, "editor"]], "A", X), B = await sharedFolder(ana, [[ben, "editor"]], "B", X);
  const up = await forFolder(ben, A.id, 2000, { Cx: X });
  await refused(() => addEntry(ben, B.id, up.id, "x.txt", X), /can only be added there/);
  const o = await s.c.load(up.id); o.bill.stored_at = Date.now() - 40 * DAY; o.bill.rb.created_at = Date.now() - 40 * DAY; await s.c.save(o);
  await addEntry(ben, A.id, up.id, "x.txt", X);
  const d = new Date(), monthStart = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1);
  assert.ok(ledger(s.c, up.id)[0].at_ms >= monthStart);
});

test("mixed places: with one place that knows payers, a payer file stays a single copy and says so", async () => {
  oldUrls.add(net.places[1].url);
  try {
    const s = await startCoord(); const X = s.C;
    const f = await sharedFolder(ana, [[ben, "editor"]], "Mixed", X);
    const up = await forFolder(ben, f.id, 2000, { Cx: X });
    await addEntry(ben, f.id, up.id, "m.txt", X);
    const o = await s.c.load(up.id);
    assert.equal(o.copies.length, 1);
    const st = await ben.client.status(X, up.id);
    assert.notEqual(st.protected, "protected"); assert.equal(st.copies.length, 1);
    // An owner's own file still gets its second copy at the older place.
    const data = randomBytes(1000);
    const mine = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
    const r = await regObj(ana, mine, "place-0", X);
    assert.equal(r.copies.length, 2);
  } finally { oldUrls.delete(net.places[1].url); }
});

test("a place rolled back to before payers: nothing deleted, nothing counted twice, no new payer files go there", async () => {
  const s = await startCoord(); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Rollback", X);
  const up = await forFolder(ben, f.id, 2000, { Cx: X, place: net.places[1] });
  await addEntry(ben, f.id, up.id, "r.txt", X);
  const before = s.c.billing.entries().length;
  oldUrls.add(net.places[1].url);
  try {
    await s.c.auditAll();
    const o = await s.c.load(up.id);
    assert.equal(o.tombstoned, false); assert.equal(s.c.billing.entries().length, before);
    assert.ok(o.copies.some((c) => c.place_id === "place-1"));
    await refused(() => ben.client.uploadTicket({ coord: X, id: "g".repeat(43), placeId: "place-1", folderId: f.id, bytes: 10 }), /cannot keep files for a shared folder's owner yet/);
  } finally { oldUrls.delete(net.places[1].url); }
});

test("download without the thumbnail: no thumbnail request, the file still checked", async () => {
  const { createClient } = await import("../lib/client.js");
  const data = randomBytes(5000);
  const up = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], meta: { name: "p.jpg" }, thumb: randomBytes(800) });
  const urls = [];
  const c = createClient({ tipId: ana.tipId, deviceSk: ana.dev.secretKey, cert: ana.cert, keyOf: book.resolver.at, fetchImpl: (u, o) => { urls.push(String(u)); return fetch(u, o); } });
  const got = await c.download({ place: net.places[0], id: up.object_id, identity: ana.session.owner, thumb: false });
  assert.equal(got.thumb, null); assert.ok(Buffer.from(got.data).equals(Buffer.from(data)));
  assert.ok(!urls.some((u) => u.endsWith("/thumb")));
  // A copy that is not the file still fails, with or without the thumbnail.
  const bad = createClient({ tipId: ana.tipId, deviceSk: ana.dev.secretKey, cert: ana.cert, keyOf: book.resolver.at, fetchImpl: async (u, o) => { const r = await fetch(u, o); if (!String(u).includes("/segments/0")) return r; const b = new Uint8Array(await r.arrayBuffer()); b[0] ^= 1; return new Response(b, { status: r.status, headers: r.headers }); } });
  await refused(() => bad.download({ place: net.places[0], id: up.object_id, identity: ana.session.owner, thumb: false }));
  // Default: the thumbnail comes too.
  urls.length = 0;
  assert.equal((await c.download({ place: net.places[0], id: up.object_id, identity: ana.session.owner })).thumb.length, 800);
  assert.ok(urls.some((u) => u.endsWith("/thumb")));
});

test("MEDIUM 3: what waits for a folder is read from the files: a deleted upload stops counting, a restart keeps the total", async () => {
  const s = await startCoord(); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Pending", X);
  const a = await forFolder(ben, f.id, 2000, { Cx: X }), b = await forFolder(ben, f.id, 2000, { Cx: X });
  const one = plan(2000).storedLen + OBJECT_OVERHEAD;
  assert.equal(s.c.repo.objects.pendingFor(ana.tipId), 2 * one);
  // Ben deletes one of them before adding it: it stops counting.
  const { tombstone: TOMB } = await import("../lib/signed.js");
  const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: a.id, owner: ben.tipId, at: Date.now() }, ben.dev.secretKey);
  await ben.client.call(X, "POST", `/v1/coord/objects/${a.id}/delete`, { tombstone: t });
  assert.equal(s.c.repo.objects.pendingFor(ana.tipId), one);
  assert.equal(s.c.repo.objects.pendingOf(ben.tipId, f.id), one);
  await s.c.close();
  const again = await startCoord({}, s.d);
  assert.equal(again.c.repo.objects.pendingFor(ana.tipId), one);
  assert.ok(b);
});

test("MEDIUM 4: a withdrawn ticket keeps its reservation and is never given again; places wait at most 25 hours for a payer upload", async () => {
  const s = await startCoord(); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Revoke", X);
  const id = "h".repeat(43);
  await ben.client.uploadTicket({ coord: X, id, placeId: "place-0", folderId: f.id, bytes: 50_000 });
  const before = s.c.repo.tickets.reservedFor(ana.tipId, 0);
  await ana.client.removeMember({ coord: X, id: f.id, tipId: ben.tipId, ownerKey: owner(ana), kemOf });
  assert.equal(s.c.repo.tickets.reservedFor(ana.tipId, 0), before, "still reserved");
  await ana.client.inviteMember({ coord: X, ownerKey: owner(ana), root: await get(ana, "folder", f.id, X), tipId: ben.tipId, kemPub: ben.session.shareIdentity.pub, role: "editor" });
  await ben.client.acceptFolder({ coord: X, id: f.id });
  await refused(() => ben.client.uploadTicket({ coord: X, id, placeId: "place-0", folderId: f.id, bytes: 50_000 }), /withdrawn/);
  const up = await forFolder(ben, f.id, 2000, { Cx: X, register: false });
  const mt = await net.places[0].gw.store.getMeta(up.id);
  assert.ok(mt.needs_registration && mt.unregistered_until - mt.created_at <= 25 * 3600e3);
});

test("MEDIUM 5: parallel tickets for one payer: only those that fit pass", async () => {
  const s = await startCoord(); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Parallel", X);
  const charge = plan(100_000).storedLen + OBJECT_OVERHEAD;
  await standing(X, ana, { state: "active", cap_bytes: charge + 1000 });
  const r = await Promise.allSettled([..."ijklm"].map((ch) => ben.client.uploadTicket({ coord: X, id: ch.repeat(43), placeId: "place-0", folderId: f.id, bytes: 100_000 })));
  assert.equal(r.filter((x) => x.status === "fulfilled").length, 1, JSON.stringify(r.map((x) => x.reason?.message ?? "ok")));
  await standing(X, ana, { state: "active", cap_bytes: 50_000_000 });
});

test("LOW 11: an entry dated into a month already sent to VP moves to the month after it", async () => {
  const d = await mkdtemp(join(tmpdir(), "tip-vault-fbr-")); dirs.push(d);
  const now = new Date(), cur = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1);
  const prev = new Date(cur - DAY).toISOString().slice(0, 7);
  const { writeFile } = await import("node:fs/promises");
  await writeFile(join(d, "usage-push.json"), JSON.stringify({ cursor: 0, months_sent: { [prev]: Date.now() } }));
  const s = await startCoord({}, d);
  const row = await s.c.billing.record({ at_ms: cur - 10 * DAY, tip_id: ana.tipId, object_id: "n".repeat(43), kind: "add", bytes: 5, source: "census" });
  assert.equal(row.at_ms, cur);
});

test("HIGH 1: no ledger entry this service writes could be refused by VP", async () => {
  const { vpEntryProblem } = await import("../coordinator/billing.js");
  // The rules themselves, as VP applies them.
  const good = { seq: 1, at_ms: Date.now(), tip_id: ana.tipId, object_id: "o".repeat(43), kind: "add", bytes: 0, source: "register" };
  assert.equal(vpEntryProblem(good, Date.now()), null);
  for (const [k, v, why] of [["object_id", "o".repeat(65), "object_id"], ["object_id", "x.y_k1234567", "object_id"], ["source", "kept", "source"], ["tip_id", "tip://id/x", "tip_id"], ["bytes", -1, "bytes"], ["at_ms", 5, "at_ms"]]) assert.equal(vpEntryProblem({ ...good, [k]: v }, Date.now()), why);
  // A bad entry is refused before it is written, so it can never reach VP.
  await assert.rejects(coord.billing.record({ at_ms: Date.now(), tip_id: ana.tipId, object_id: "p".repeat(43), kind: "add", bytes: 1, source: "kept" }), /refused by VP \(source\)/);
  // Every entry every coordinator in this file wrote.
  for (const c of coords) for (const e of c.billing.entries()) assert.equal(vpEntryProblem(e, Date.now()), null, JSON.stringify(e));
});

test("a creator gives up their own unfinished upload: slot and bytes freed at once; nothing else can be aborted", async () => {
  const P0 = net.places[0];
  assert.ok((await (await fetch(P0.url + "/v1/vault/health")).json()).features.includes("upload-abort"));
  const stuck = async () => { let id = null; await assert.rejects(vic.client.upload({ place: P0, slot: 0, length: 5000, readData: () => { throw new Error("interrupted"); }, recipients: [vic.session.owner], getTicket: async (x) => { id = x; return null; } }), /interrupted/); return id; };
  const ids3 = [await stuck(), await stuck(), await stuck()];
  const data = randomBytes(1000);
  const one = () => vic.client.upload({ place: P0, slot: 0, length: data.length, readData: rd(data), recipients: [vic.session.owner] });
  await refused(one, /at a time/);
  // Someone else cannot abort it; its creator can.
  await refused(() => ana.client.abortUpload({ place: P0, id: ids3[0] }), /No such upload/);
  await vic.client.abortUpload({ place: P0, id: ids3[0] });
  assert.equal(await P0.gw.store.getMeta(ids3[0]), null);
  const done = await one();
  // A finished upload is deleted, never aborted.
  await refused(() => vic.client.abortUpload({ place: P0, id: done.object_id }), /finished/);
  for (const id of ids3.slice(1)) await vic.client.abortUpload({ place: P0, id });
});

test("MEDIUM 1: an editor's own plain_len (0 or missing) neither shrinks what waits nor what the owner is billed", async () => {
  const s = await startCoord(); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Liar", X);
  for (const lie of [0, undefined]) {
    // Ben's device, changed to sign a receipt with another plain_len.
    const { createClient } = await import("../lib/client.js");
    const liar = createClient({ tipId: ben.tipId, deviceSk: ben.dev.secretKey, cert: ben.cert, keyOf: book.resolver.at, fetchImpl: async (u, o) => {
      if (!String(u).endsWith("/complete")) return fetch(u, o);
      const b = JSON.parse(new TextDecoder().decode(o.body)); const body = { ...b.receipt.body }; if (lie === undefined) delete body.plain_len; else body.plain_len = lie;
      b.receipt = RECEIPT.sign(body, ben.dev.secretKey);
      const bytes = new TextEncoder().encode(JSON.stringify(b)), url = new URL(u);
      const h = await signRequest({ method: "POST", path: url.pathname, body: bytes, deviceSk: ben.dev.secretKey, cert: ben.cert, aud: "place-0" });
      return fetch(u, { ...o, body: bytes, headers: { ...h, "content-type": "application/json" } });
    } });
    const data = randomBytes(200_000);
    const up = await liar.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ben.session.owner], getTicket: (id) => liar.uploadTicket({ coord: X, id, placeId: "place-0", folderId: f.id, bytes: data.length }) });
    await regObj(ben, up, "place-0", X);
    const o = await s.c.load(up.object_id);
    assert.equal(o.charge, o.bill.rb.stored_len + OBJECT_OVERHEAD);
    assert.ok(s.c.repo.objects.pendingOf(ben.tipId, f.id) >= 200_000);
    await addEntry(ben, f.id, up.object_id, "big.bin", X);
    const row = ledger(s.c, up.object_id)[0];
    assert.equal(row.tip_id, ana.tipId);
    assert.equal(row.bytes, billedBytes({ stored_len: o.bill.rb.stored_len, n: o.bill.rb.n }).bytes);
    assert.ok(row.bytes > 190_000, String(row.bytes));
  }
});

test("MEDIUM 2: a remove is dated in its own month; one that must move never bills the next month", async () => {
  const TOKEN = "usage-token";
  const intake = await startUsageIntake({ auditPubs: () => [auditSig.publicKey], token: TOKEN });
  try {
    const s = await startCoord({ usage: { url: intake.url, token: TOKEN, retryMs: 10, everyMs: 0 } });
    const nowD = new Date(), cur = Date.UTC(nowD.getUTCFullYear(), nowD.getUTCMonth(), 1);
    const curMonth = new Date(cur).toISOString().slice(0, 7), prevMonth = new Date(cur - DAY).toISOString().slice(0, 7);
    // Trash due before the month is sent: expired first, so its removal carries its real date.
    const data = randomBytes(3000);
    const mine = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] });
    await regObj(ana, mine, "place-0", s.C);
    await ana.client.trash({ coord: s.C, id: mine.object_id });
    const o = await s.c.load(mine.object_id); const until = s.c.billing.addOf(mine.object_id).at_ms + 5; o.state.trash.until = until; await s.c.save(o);
    await new Promise((r) => setTimeout(r, 20));
    const r = await s.c.billing.pushUsage({ months: [curMonth] });
    assert.equal(r.ok, true, JSON.stringify(r));
    const rm = [...intake.ledger.values()].find((e) => e.object_id === mine.object_id && e.kind === "remove");
    assert.ok(rm, "the removal went with the batch"); assert.equal(rm.at_ms, until);
    // Last resort: a removal dated in a month already sent is put at that month's last millisecond.
    const intake2 = await startUsageIntake({ auditPubs: () => [auditSig.publicKey], token: TOKEN });
    const s2 = await startCoord({ usage: { url: intake2.url, token: TOKEN, retryMs: 10, everyMs: 0 } });
    await s2.c.billing.record({ at_ms: cur - 20 * DAY, tip_id: vic.tipId, object_id: "q".repeat(43), kind: "add", bytes: 1000, source: "census" });
    assert.equal((await s2.c.billing.pushUsage({ months: [prevMonth] })).ok, true); await intake2.close();
    const late = await s2.c.billing.record({ at_ms: cur - 5 * DAY, tip_id: vic.tipId, object_id: "q".repeat(43), kind: "remove", source: "tombstone" });
    assert.equal(late.at_ms, cur - 1);
    const jan = s2.c.billing.monthStatement(vic.tipId, curMonth);
    assert.equal(jan.peak_bytes, 0); assert.equal(jan.start_bytes, 0);
  } finally { await intake.close(); }
});

test("MEDIUM 3 and LOW 5: health counts waiting payer uploads; one shared all the same ends with 30 days' grace", async () => {
  const s = await startCoord(); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Health", X);
  const w = await forFolder(ben, f.id, 2000, { Cx: X });
  let h = await (await fetch(X.url + "/v1/coord/health")).json();
  assert.equal(h.payer_pending, 1); assert.equal(h.payer_unremovable, 0);
  let o = await s.c.load(w.id); o.state.shared_ever = true; o.created_at -= 4 * DAY; await s.c.save(o);
  await s.c.auditAll();
  h = await (await fetch(X.url + "/v1/coord/health")).json();
  assert.equal(h.payer_unremovable, 1);
  o = await s.c.load(w.id); o.events.find((e) => /shared all the same/.test(e.what)).at -= 3 * DAY; await s.c.save(o);
  // The places hold the same altered history.
  for (const c of o.copies) { const pl = net.places.find((x) => x.id === c.place_id); const pm = await pl.gw.store.getMeta(w.id); pm.file_state.shared_ever = true; await pl.gw.store.putMeta(w.id, pm); }
  await s.c.auditAll();
  o = await s.c.load(w.id);
  assert.equal(o.tombstoned, true); assert.equal(o.tombstone.payer_delete.body.grace, true); assert.deepEqual(ledger(s.c, w.id), []);
  const mt = await net.places[0].gw.store.getMeta(w.id);
  assert.equal(mt.state, "deleted"); assert.ok(mt.purge_after - Date.now() > 29 * DAY);
  h = await (await fetch(X.url + "/v1/coord/health")).json();
  assert.equal(h.payer_pending, 0); assert.equal(h.payer_unremovable, 0);
});

test("LOW 6: a withdrawn ticket's row, once expired, is issued afresh (not withdrawn)", async () => {
  const s = await startCoord(); const X = s.C;
  const f = await sharedFolder(ana, [[ben, "editor"]], "Fresh", X);
  const id = "r".repeat(43);
  await ben.client.uploadTicket({ coord: X, id, placeId: "place-0", folderId: f.id, bytes: 100 });
  await ana.client.setMemberRole({ coord: X, id: f.id, tipId: ben.tipId, role: "viewer" });
  assert.equal(s.c.repo.tickets.get(id).revoked, true);
  s.c.repo.db.prepare("UPDATE tickets SET expires_at = 1, kept_until = 1 WHERE object_id = ?").run(id);
  s.c.repo.tickets.set("s".repeat(43), { owner: ben.tipId, place_id: "place-0", expires_at: 1, kept_until: 1 });
  await ana.client.setMemberRole({ coord: X, id: f.id, tipId: ben.tipId, role: "editor" });
  await ben.client.uploadTicket({ coord: X, id, placeId: "place-0", folderId: f.id, bytes: 100 });
  assert.equal(s.c.repo.tickets.get(id).revoked, false);
  assert.equal(s.c.repo.tickets.get("s".repeat(43)), null, "expired rows pruned before the new one is written");
});
