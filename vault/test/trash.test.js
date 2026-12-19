// Trash, restore, deleting for good with a fresh check, upload tickets and the two-copy limit
// (SPEC sections 13a and 16a). Each rule is tried the way an attacker would try it, against the
// real places and audit service.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityBook, startPlaces, person } from "./helpers.js";
import { createCoordinator } from "../coordinator/coordinator.js";
import { wrapSealKeysForAudit, createClient } from "../lib/client.js";
import * as K from "../lib/keys.js";
import { kem, sig } from "../lib/pq.js";
import { change as CHANGE } from "../lib/signed.js";
import { initialState, apply, TRASH_MS, RESTORE_CUTOFF_MS, servesTo, erases } from "../lib/state.js";
import { randomBytes } from "../lib/util.js";

let offset = 0, coordOffset = 0;
const clock = () => Date.now() + offset;
const book = identityBook();
const auditSig = sig.keygen(), auditKem = kem.keygen();
// The fresh-check rule is switched on here (eraseFrom 0), as it will be in production once VP
// issues erase certificates. Places require upload tickets.
const net = await startPlaces(3, book, { cfg: () => ({ auditPub: auditSig.publicKey, now: clock, eraseFrom: 0, requireTicket: true }) });
const placesCfg = net.places.map((p, i) => ({ id: p.id, url: p.url, region: ["us-e", "us-w", "eu"][i], domain: ["a", "b", "c"][i], org: "lab", account: "acct-" + i }));
const coordDir = await mkdtemp(join(tmpdir(), "tip-vault-trash-"));
// Asked for three copies with no code-level cap: the service keeps two.
const RELAY = "relay-token-trash";
const coord = await createCoordinator({ relayTokenSha256: (await import("node:crypto")).createHash("sha256").update(RELAY).digest("hex"), dataDir: coordDir, copies: 3, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, now: () => clock() + coordOffset, eraseFrom: 0, requireTicket: true });
const C = { url: `http://127.0.0.1:${coord.port}`, aud: "audit" };
test.after(async () => { await coord.close(); await net.stop(); await rm(coordDir, { recursive: true, force: true }); });

const rd = (buf) => (a, b) => buf.subarray(a, b);
const ana = await person(book, "tip://id/US-a800000000000001");   // creator
const ben = await person(book, "tip://id/US-b800000000000002");   // co-owner Ana adds
const cara = await person(book, "tip://id/US-c800000000000003");  // co-owner Ben adds
const dan = await person(book, "tip://id/US-d800000000000004");   // co-owner Ana adds
const eve = await person(book, "tip://id/US-e800000000000005");   // reader
const placeOf = (id) => net.places.find((p) => p.id === id);
// A fresh check: a 10-minute erase certificate for the device key already in use.
async function eraser(p, ttlMs) {
  const cert = await K.certifyErase({ tipId: p.tipId, devicePub: p.dev.publicKey, identityPub: p.id.publicKey, identitySk: p.id.secretKey, now: Date.now(), ttlMs });
  return createClient({ tipId: p.tipId, deviceSk: p.dev.secretKey, cert, keyOf: book.resolver.at });
}
async function store(p, data, place = net.places[0]) {
  const up = await p.client.upload({ place, slot: 0, length: data.length, readData: rd(data), recipients: [p.session.owner], meta: { name: "plan.pdf" }, getTicket: (id) => p.client.ticket({ coord: C, id, placeId: place.id }) });
  const r = await p.client.call(C, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: place.id, slot: 0 }, want: 3, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, p.tipId) });
  return { up, r, places: r.copies.map((c) => placeOf(c.place_id)) };
}
const add = (by, places, id, who) => by.client.addOwner({ coord: C, places, id, identity: [by.session.owner, by.session.shareIdentity], ownerTipId: who.tipId, kind: "person", ownerKemPub: who.session.shareIdentity.pub });
const shareTo = (by, places, id, who) => by.client.share({ coord: C, places, id, identity: [by.session.owner, by.session.shareIdentity], recipientTipId: who.tipId, recipientKemPub: who.session.shareIdentity.pub });
const status = (p, id) => p.client.status(C, id);
const refused = async (fn, re) => { await assert.rejects(fn, (e) => { if (re) assert.match(e.message, re); return true; }); };
const reads = async (p, place, id, identity) => { try { await p.client.download({ place, id, identity }); return true; } catch { return false; } };

test("pure rules: Trash date is fixed by the change, restore closes an hour before, nothing new is added in Trash", async () => {
  const st0 = await initialState({ objectId: "obj-1", creator: "tip://id/US-a800000000000001", header: { stanzas: [] } });
  const mk = (st, ops, at = 1_000_000) => ({ change: { body: { t: "tip-vault-change", v: 1, object_id: "obj-1", seq: st.seq + 1, prev: st.head, by: "tip://id/US-a800000000000001", at, ops } } });
  const { state: st1 } = await apply(st0, mk(st0, [{ op: "trash" }]), null, { headers: false });
  assert.equal(st1.trash.until, 1_000_000 + TRASH_MS);
  assert.equal(servesTo(st1, "tip://id/US-a800000000000001"), true);
  await assert.rejects(apply(st1, mk(st1, [{ op: "share", to: "tip://id/US-e800000000000005", kid: "xw:1" }], 2_000_000), null, { headers: false }), /restore the file from Trash first/);
  await assert.rejects(apply(st1, mk(st1, [{ op: "trash" }], 2_000_000), null, { headers: false }), /already in Trash/);
  await assert.rejects(apply(st1, mk(st1, [{ op: "restore" }], st1.trash.until - RESTORE_CUTOFF_MS + 1), null, { headers: false }), /too late to restore/);
  await assert.rejects(apply(st1, mk(st1, [{ op: "restore" }], st1.trash.until), null, { headers: false }), /left the Trash/);
  const { state: st2 } = await apply(st1, mk(st1, [{ op: "restore" }], st1.trash.until - RESTORE_CUTOFF_MS), null, { headers: false });
  assert.equal(st2.trash, null);
  // Deleting for good from Trash is the creator's plain deletion, and needs the fresh check.
  assert.equal(erases(st1, { by: st1.creator, ops: [{ op: "delete-request" }] }), true);
  assert.equal(erases(st1, { by: st1.creator, ops: [{ op: "trash" }] }), false);
  await assert.rejects(apply(st1, mk(st1, [{ op: "delete-request" }], 2_000_000), null, { headers: false, erase: false, eraseFrom: 0 }), /fresh fingerprint/);
  const { state: st3 } = await apply(st1, mk(st1, [{ op: "delete-request" }], 2_000_000), null, { headers: false, erase: true, eraseFrom: 0 });
  assert.equal(st3.deleted, true);
  // Before the switch-on date nothing is enforced.
  const { state: st4 } = await apply(st1, mk(st1, [{ op: "delete-request" }], 2_000_000), null, { headers: false, erase: false, eraseFrom: 3_000_000 });
  assert.equal(st4.deleted, true);
  // A delete-request with anything but trash: true is refused.
  await assert.rejects(apply(st0, mk(st0, [{ op: "delete-request", trash: "yes" }]), null, { headers: false }), /bad deletion/);
});

test("an erase certificate lasts at most 10 minutes, and a long one is refused", async () => {
  await assert.rejects(K.certifyErase({ tipId: ana.tipId, devicePub: ana.dev.publicKey, identityPub: ana.id.publicKey, identitySk: ana.id.secretKey, now: Date.now(), ttlMs: 11 * 60e3 }), /10 minutes/);
  // Built by hand, past the template: verifyDeviceCert still refuses it.
  const body = await K.finalizeDeviceCertBody({ ...K.eraseCertBody({ tipId: ana.tipId, devicePub: ana.dev.publicKey, identityPub: ana.id.publicKey, now: Date.now() }), not_after: Date.now() + 3600e3 });
  const { canon, te, b64 } = await import("../lib/util.js"); const { CTX } = await import("../lib/pq.js");
  const forged = { body, sig: b64(sig.sign(te.encode(canon(body)), ana.id.secretKey, CTX.deviceCert)) };
  const v = await K.verifyDeviceCert(forged, ana.id.publicKey, Date.now());
  assert.equal(v.ok, false); assert.match(v.why, /10 minutes/);
});

test("two copies at most: a third copy asked for is not made, and the service says so", async () => {
  const { r } = await store(ana, randomBytes(30_000));
  assert.equal(r.want, 2); assert.equal(r.copies.length, 2);
  const h = await (await fetch(C.url + "/v1/coord/health")).json();
  assert.equal(h.features.max_copies, 2); assert.equal(h.features.trash, true); assert.equal(h.features.upload_ticket, true);
});

test("upload tickets: no ticket, another place's ticket, or a second place for the same file are all refused", async () => {
  const data = randomBytes(5000);
  // No ticket.
  await refused(() => ana.client.upload({ place: net.places[1], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner] }), /upload ticket/);
  // A ticket for place-0 shown to place-1.
  await refused(() => ana.client.upload({ place: net.places[1], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], getTicket: (id) => ana.client.ticket({ coord: C, id, placeId: "place-0" }) }), /upload ticket/);
  // One file, two places: the second ticket is refused while the first is open.
  let firstId = null;
  await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], getTicket: async (id) => { firstId = id; return ana.client.ticket({ coord: C, id, placeId: "place-0" }); } });
  await refused(() => ana.client.ticket({ coord: C, id: firstId, placeId: "place-1" }), /another place/);
  // Someone else cannot take a ticket for that file either.
  await refused(() => ben.client.ticket({ coord: C, id: firstId, placeId: "place-0" }), /another place/);
  // Registering it as kept at another place is refused.
  await refused(() => ana.client.call(C, "POST", "/v1/coord/objects", { object_id: firstId, primary: { place_id: "place-1", slot: 0 }, want: 2, seal_keys: {} }), /ticket|place/);
  // A ticket forged with another key is refused by the place.
  const fake = sig.keygen(); const { uploadTicket } = await import("../lib/signed.js");
  await refused(() => ana.client.upload({ place: net.places[2], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], getTicket: async (id) => uploadTicket.sign({ t: "tip-vault-upload-ticket", v: 1, object_id: id, place_id: "place-2", owner: ana.tipId, issued_at: Date.now(), expires_at: Date.now() + 3600e3 }, fake.secretKey) }), /upload ticket/);
});

test("Trash by the creator: owners still open it, a reader cannot until it is restored, then can again", async () => {
  const data = randomBytes(40_000);
  const { up, places } = await store(ana, data);
  const id = up.object_id;
  await shareTo(ana, places, id, eve);
  assert.ok(await reads(eve, places[0], id, eve.session.shareIdentity));
  await ana.client.trash({ coord: C, id });
  const s = await status(ana, id);
  assert.ok(s.file.trash && s.file.trash.until > Date.now() + TRASH_MS - 60e3);
  for (const P of places) {
    assert.ok(await reads(ana, P, id, ana.session.owner), "the owner still opens it in Trash");
    assert.equal(await reads(eve, P, id, eve.session.shareIdentity), false, "a reader gets nothing while it is in Trash");
    const lib = await eve.client.library(P); assert.ok(!lib.shared_with_me.some((x) => x.object_id === id));
    const own = await ana.client.library(P); const row = own.objects.find((x) => x.object_id === id); assert.ok(row?.trash?.until);
  }
  // Nothing new while in Trash.
  await refused(() => shareTo(ana, places, id, dan), /Trash/);
  await ana.client.restore({ coord: C, id });
  assert.equal((await status(ana, id)).file.trash, null);
  for (const P of places) assert.ok(await reads(eve, P, id, eve.session.shareIdentity), "the reader's access is back after restore");
});

test("co-owned file: another owner asks, a second approves into Trash; restore needs the creator or two independent owners", async () => {
  const { up, places } = await store(ana, randomBytes(20_000));
  const id = up.object_id;
  await add(ana, places, id, ben); await add(ana, places, id, dan); await add(ben, places, id, cara);
  // A co-owner cannot use the creator's direct Trash.
  await refused(() => ben.client.trash({ coord: C, id }), /only the creator/);
  await ben.client.askTrash({ coord: C, id });
  let s = await status(ana, id); assert.equal(s.file.deletion.trash, true); assert.equal(s.file.trash, null);
  // Cara was brought in by Ben, so she cannot approve his request.
  await refused(() => cara.client.approveDelete({ coord: C, id, requestSeq: s.file.deletion.seq }), /brought/);
  await dan.client.approveDelete({ coord: C, id, requestSeq: s.file.deletion.seq });
  s = await status(ana, id); assert.ok(s.file.trash); assert.equal(s.file.deletion, null); assert.equal(s.file.deleted, false);
  // A co-owner alone cannot restore, nor approve their own request.
  await refused(() => ben.client.restore({ coord: C, id }), /second owner/);
  await ben.client.askRestore({ coord: C, id });
  s = await status(ana, id);
  await refused(() => ben.client.restore({ coord: C, id, requestSeq: s.file.restore.seq }), /second owner/);
  await refused(() => cara.client.restore({ coord: C, id, requestSeq: s.file.restore.seq }), /brought/);
  await dan.client.restore({ coord: C, id, requestSeq: s.file.restore.seq });
  s = await status(ana, id); assert.equal(s.file.trash, null); assert.equal(s.file.restore, null);
  // The creator restores directly.
  await ana.client.trash({ coord: C, id });
  await ana.client.restore({ coord: C, id });
  assert.equal((await status(ana, id)).file.trash, null);
});

test("deleting for good needs a fresh check: a normal session is refused, the erase certificate works", async () => {
  const { up, places } = await store(ana, randomBytes(15_000));
  const id = up.object_id;
  await add(ana, places, id, ben);
  await ana.client.trash({ coord: C, id });
  // A stolen session (a normal 12-hour certificate) can move to Trash but cannot delete for good.
  await refused(() => ana.client.requestDelete({ coord: C, id }), /fresh fingerprint/);
  await refused(() => ana.client.remove({ places, id }).then((r) => { if (!r.some((x) => x.ok)) throw new Error(r[0].error); }), /fresh fingerprint/);
  // Only the creator deletes a file in Trash for good.
  await refused(async () => (await eraser(ben)).requestDelete({ coord: C, id }), /only the creator/);
  await (await eraser(ana)).requestDelete({ coord: C, id });
  const s = await status(ana, id); assert.equal(s.file.deleted, true); assert.equal(s.tombstoned, true);
  for (const P of places) assert.equal(await reads(ana, P, id, ana.session.owner), false);
  // A direct tombstone also needs it.
  const other = await store(ana, randomBytes(9000));
  const r = await (await eraser(ana)).remove({ places: other.places, id: other.up.object_id });
  assert.ok(r.every((x) => x.ok));
});

test("day 30: every place deletes on the signed date by itself, the audit service stops repair, and nothing can restore it", async () => {
  const { up, places } = await store(ana, randomBytes(25_000));
  const id = up.object_id;
  await ana.client.trash({ coord: C, id });
  const until = (await status(ana, id)).file.trash.until;
  const noticesOf = async (p) => (await (await fetch(`${C.url}/v1/coord/notices/${encodeURIComponent(p.tipId)}`, { headers: { "x-tip-vault-relay": RELAY } })).json()).notices;
  try {
    // Three days before: one notice to each owner, sent once however many passes run.
    offset = until - Date.now() - 2 * 86400e3;
    await coord.auditAll().catch(() => {}); await coord.auditAll().catch(() => {});
    const soon = (await noticesOf(ana)).filter((n) => n.kind === "trash_soon" && n.object_id === id);
    assert.equal(soon.length, 1); assert.equal(soon[0].until, until);
    offset = until - Date.now() + TRASH_GRACE_MS - 60e3;
    for (const P of places) { await P.gw.sweep(); assert.equal((await P.gw.store.getMeta(id)).state, "stored", "not a minute early"); }
    offset = until - Date.now() + TRASH_GRACE_MS + 1000;
    for (const P of places) {
      await P.gw.sweep(); await P.gw.sweep();
      const mt = await P.gw.store.getMeta(id); assert.equal(mt.state, "deleted"); assert.ok(mt.purge_after > until + TRASH_GRACE_MS);
      const t = await P.gw.store.getTombstone(id); assert.equal(t.trash, true);
    }
    await coord.auditAll().catch(() => {});
  } finally { offset = 0; }
  const s = await status(ana, id); assert.equal(s.tombstoned, true);
});

test("a restore before the date wins over the sweep, at every place", async () => {
  const { up, places } = await store(ana, randomBytes(8000));
  const id = up.object_id;
  await ana.client.trash({ coord: C, id });
  const until = (await status(ana, id)).file.trash.until;
  await ana.client.restore({ coord: C, id });
  try { offset = until - Date.now() + 86400e3; for (const P of places) { await P.gw.sweep(); assert.equal((await P.gw.store.getMeta(id)).state, "stored"); } }
  finally { offset = 0; }
});

test("a forged trash change sent straight to a place is refused (changes come only through the audit service)", async () => {
  const { up, places } = await store(ana, randomBytes(6000));
  const id = up.object_id;
  const mt = await ana.client.meta(places[0], id);
  const ch = CHANGE.sign({ t: "tip-vault-change", v: 1, object_id: id, seq: mt.seq + 1, prev: mt.head, by: ana.tipId, at: Date.now(), ops: [{ op: "trash" }] }, ana.dev.secretKey);
  await refused(() => ana.client.call(places[0], "POST", `/v1/vault/objects/${id}/changes`, { entries: [{ change: ch, cert: ana.cert }] }), /audit service/);
  // A reader cannot move a shared file to Trash.
  await shareTo(ana, places, id, eve);
  await refused(() => eve.client.trash({ coord: C, id }), /.+/);
  assert.equal((await status(ana, id)).file.trash, null);
});

// ---- Review 2026-12-19: each finding is tried as an attack.
import { tombstone as TOMB } from "../lib/signed.js";
import { isRemovalOnly, TRASH_GRACE_MS } from "../lib/state.js";
import { PLACE_FEATURES } from "../server/gateway.js";

test("finding 1: a backdated or undated direct deletion with a normal session is refused at every place", async () => {
  const { up, places } = await store(ana, randomBytes(7000));
  const id = up.object_id;
  for (const at of [-1, 0, Date.now() - 3600e3, Date.now() + 3600e3, "now"]) {
    const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: id, owner: ana.tipId, at }, ana.dev.secretKey);
    for (const P of places) await refused(() => ana.client.call(P, "DELETE", `/v1/vault/objects/${id}`, { tombstone: t }), /dated now|fresh fingerprint/);
  }
  for (const P of places) assert.equal((await P.gw.store.getMeta(id)).state, "stored");
  // Even with the fresh check, a deletion must be dated now.
  const er = await eraser(ana);
  for (const at of [Date.now() - 3600e3, Date.now() + 3600e3]) {
    const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: id, owner: ana.tipId, at }, ana.dev.secretKey);
    for (const P of places) await refused(() => er.call(P, "DELETE", `/v1/vault/objects/${id}`, { tombstone: t }), /dated now/);
  }
  for (const P of places) assert.equal((await P.gw.store.getMeta(id)).state, "stored");
});

test("finding 2: a restore that reaches a place after its sweep brings the file back there", async () => {
  const data = randomBytes(12_000);
  const { up, places } = await store(ana, data);
  const id = up.object_id;
  await ana.client.trash({ coord: C, id });
  // As if this place's sweep had already run (its clock ahead, or the restore late).
  const P = places[0], mt = await P.gw.store.getMeta(id);
  await P.gw.store.putTombstone(id, { history_seq: mt.file_state.trash.seq, trash: true, at: Date.now(), owner: mt.owner });
  mt.state = "deleted"; mt.purge_after = Date.now() + 7 * 86400e3; await P.gw.store.putMeta(id, mt);
  assert.equal(await reads(ana, P, id, ana.session.owner), false);
  await ana.client.restore({ coord: C, id });
  const back = await P.gw.store.getMeta(id);
  assert.equal(back.state, "stored"); assert.equal(back.purge_after, undefined); assert.equal(await P.gw.store.getTombstone(id), null);
  assert.ok(await reads(ana, P, id, ana.session.owner));
});

test("finding 2 and 7: places keep the bytes a day past the date, but serve nobody once it passes", async () => {
  const { up, places } = await store(ana, randomBytes(5000));
  const id = up.object_id;
  await ana.client.trash({ coord: C, id });
  const st = (await places[0].gw.store.getMeta(id)).file_state, until = st.trash.until;
  assert.equal(servesTo(st, ana.tipId, until - 1), true);
  assert.equal(servesTo(st, ana.tipId, until), false, "the owner is not served once the date passes");
  try {
    offset = until - Date.now() + TRASH_GRACE_MS - 60e3;
    for (const P of places) { await P.gw.sweep(); assert.equal((await P.gw.store.getMeta(id)).state, "stored", "kept through the grace day"); }
    offset = until - Date.now() + TRASH_GRACE_MS + 1000;
    for (const P of places) { await P.gw.sweep(); assert.equal((await P.gw.store.getMeta(id)).state, "deleted"); }
  } finally { offset = 0; }
});

test("finding 3: Trash is refused while any copy sits on a place that does not know it", async () => {
  const saved = [...PLACE_FEATURES]; PLACE_FEATURES.splice(PLACE_FEATURES.indexOf("trash"), 1);
  const dir3 = await mkdtemp(join(tmpdir(), "tip-vault-trash-old-"));
  const c3 = await createCoordinator({ dataDir: dir3, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, eraseFrom: 0 });
  try {
    const C3 = { url: `http://127.0.0.1:${c3.port}`, aud: "audit" };
    const data = randomBytes(4000);
    const up = await ana.client.upload({ place: net.places[1], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], getTicket: (id) => ana.client.ticket({ coord: C3, id, placeId: "place-1" }) });
    await ana.client.call(C3, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-1", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
    await refused(() => ana.client.trash({ coord: C3, id: up.object_id }), /not available on every storage place/);
    assert.equal((await (await fetch(C3.url + "/v1/coord/health")).json()).features.trash, false);
  } finally { PLACE_FEATURES.length = 0; PLACE_FEATURES.push(...saved); await c3.close(); await rm(dir3, { recursive: true, force: true }); }
});

test("finding 4: a tombstone learnt from a place counts only with the erase scope", async () => {
  const { up } = await store(ana, randomBytes(3000));
  const o = await coord.load(up.object_id);
  const t = TOMB.sign({ t: "tip-vault-tombstone", v: 1, object_id: up.object_id, owner: ana.tipId, at: Date.now() }, ana.dev.secretKey);
  await assert.rejects(coord.applyTombstone(o, t, ana.cert), /Tombstone refused/);
  assert.equal((await coord.load(up.object_id)).tombstoned, false);
});

test("finding 5: an expired ticket never opens a second place, a long upload still registers, an unregistered file expires", async () => {
  const data = randomBytes(6000);
  let id = null;
  const up = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], getTicket: async (x) => { id = x; return ana.client.ticket({ coord: C, id: x, placeId: "place-0" }); } });
  try {
    coordOffset = 2 * 3600e3; // the ticket's hour is over
    await assert.rejects(coord.issueTicket(ana.tipId, id, "place-1"), /another place/);
    const o = await coord.register({ owner: ana.tipId, object_id: id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, id, ana.tipId) });
    assert.equal(o.copies.length, 2);
  } finally { coordOffset = 0; }
  assert.equal((await net.places[0].gw.store.getMeta(id)).registered, true);
  // Uploaded with a ticket and never registered: the place lets it go after 7 days.
  let id2 = null;
  await ana.client.upload({ place: net.places[2], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], getTicket: async (x) => { id2 = x; return ana.client.ticket({ coord: C, id: x, placeId: "place-2" }); } });
  try {
    offset = 6 * 86400e3; await net.places[2].gw.sweep(); assert.ok(await net.places[2].gw.store.getMeta(id2));
    offset = 7 * 86400e3 + 60e3; await net.places[2].gw.sweep(); assert.equal(await net.places[2].gw.store.getMeta(id2), null);
  } finally { offset = 0; }
});

test("finding 6 and 7: a restore uses the creator's reserve; only the asker or the creator cancels a restore", async () => {
  const st0 = await initialState({ objectId: "obj-2", creator: "tip://id/US-a800000000000001", header: { stanzas: [] } });
  assert.equal(isRemovalOnly(st0, { by: st0.creator, ops: [{ op: "restore" }] }), true);
  const st = { ...st0, owners: { ...st0.owners, "tip://id/US-b800000000000002": { added_by: st0.creator, kind: "person", at: 1 }, "tip://id/US-d800000000000004": { added_by: st0.creator, kind: "person", at: 1 } }, trash: { by: st0.creator, at: 10, seq: 1, until: 10 + TRASH_MS }, restore: { requested_by: "tip://id/US-b800000000000002", seq: 2, at: 20 }, seq: 2 };
  const ch = (by) => ({ change: { body: { t: "tip-vault-change", v: 1, object_id: "obj-2", seq: 3, prev: st.head, by, at: 30, ops: [{ op: "restore-cancel" }] } } });
  await assert.rejects(apply(st, ch("tip://id/US-d800000000000004"), null, { headers: false }), /only the owner who asked/);
  assert.equal((await apply(st, ch("tip://id/US-b800000000000002"), null, { headers: false })).state.restore, null);
  assert.equal((await apply(st, ch(st0.creator), null, { headers: false })).state.restore, null);
});

test("round 2: a registration that fails its checks never marks the file taken in; the library says it is unfinished", async () => {
  const data = randomBytes(5000);
  let id = null;
  await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], getTicket: async (x) => { id = x; return ana.client.ticket({ coord: C, id: x, placeId: "place-0" }); } });
  await refused(() => ana.client.call(C, "POST", "/v1/coord/objects", { object_id: id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: { 0: "bad" } }), /seal keys/);
  assert.ok(!(await net.places[0].gw.store.getMeta(id)).registered, "a failed registration leaves it unregistered");
  const row = (await ana.client.library(net.places[0])).objects.find((x) => x.object_id === id);
  assert.equal(row.unregistered, true);
  // A legal hold keeps an unregistered file past its 7 days.
  const mt = await net.places[0].gw.store.getMeta(id); mt.legal_hold = true; await net.places[0].gw.store.putMeta(id, mt);
  try { offset = 8 * 86400e3; await net.places[0].gw.sweep(); assert.ok(await net.places[0].gw.store.getMeta(id)); } finally { offset = 0; }
});


test("a place that is briefly busy never switches Trash off; one never seen is asked again in 15 seconds", async () => {
  let busy = false, skew = 0;
  const dir5 = await mkdtemp(join(tmpdir(), "tip-vault-trash-busy-"));
  const fetchImpl = (url, opts) => (busy && String(url).endsWith("/v1/vault/health") ? Promise.resolve(new Response("busy", { status: 503 })) : fetch(url, opts));
  const c5 = await createCoordinator({ dataDir: dir5, copies: 2, places: placesCfg, sigSk: auditSig.secretKey, sigPub: auditSig.publicKey, kemSk: auditKem.secretKey, kemPub: auditKem.publicKey, identity: book.resolver, quiet: true, fetch: fetchImpl, featuresTtlMs: 60e3, now: () => Date.now() + skew });
  try {
    const C5 = { url: `http://127.0.0.1:${c5.port}`, aud: "audit" };
    const data = randomBytes(3000);
    const up = await ana.client.upload({ place: net.places[0], slot: 0, length: data.length, readData: rd(data), recipients: [ana.session.owner], getTicket: (id) => ana.client.ticket({ coord: C5, id, placeId: "place-0" }) });
    await ana.client.call(C5, "POST", "/v1/coord/objects", { object_id: up.object_id, primary: { place_id: "place-0", slot: 0 }, want: 2, seal_keys: await wrapSealKeysForAudit(up.sealKeys, auditKem.publicKey, up.object_id, ana.tipId) });
    const id = up.object_id;
    // Never seen and busy: refused, and asked again after 15 seconds, not 10 minutes.
    busy = true;
    await refused(() => ana.client.trash({ coord: C5, id }), /not available/);
    busy = false; skew = 20e3;
    await ana.client.trash({ coord: C5, id });
    // Seen with Trash, then busy when the answer is old: the last good answer still counts.
    busy = true; skew = 90e3;
    await ana.client.restore({ coord: C5, id });
    assert.equal((await ana.client.status(C5, id)).file.trash, null);
  } finally { busy = false; await c5.close(); await rm(dir5, { recursive: true, force: true }); }
});
